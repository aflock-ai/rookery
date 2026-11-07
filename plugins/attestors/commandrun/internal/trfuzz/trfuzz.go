// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package trfuzz is a differential fuzzer for the command-run tracer. It
// generates random file-I/O programs from a seed, each of which records its
// own ground truth (the exact files it read, wrote and exec'd, with content
// hashes) over a side channel the tracer does not treat as build I/O. A
// harness runs the program under cilock, parses the resulting command-run
// attestation into an Observed, and Diff compares it against the recorded
// Truth. A divergence the program's own operations do not justify is a
// finding; Minimize delta-debugs the operation sequence down to the ops the
// finding needs so the result replays as a small reproducer.
//
// The package itself is platform-neutral and has no build tag: the generator,
// the minimizer and the oracle are pure data transforms that compile and test
// everywhere. Only the harness that actually spawns a traced program is
// Linux-only, and it lives behind its own tag.
package trfuzz

import (
	"errors"
	"math/rand"
	"path/filepath"
	"sort"
)

// OpKind is one file-I/O primitive the generated program performs. The set is
// the tracer's attack surface: every syscall family and indirection that has
// ever hidden a read, a write or an exec from a build tracer.
type OpKind string

const (
	OpOpen          OpKind = "open"            // open(2)/openat(2) of a file, read it
	OpOpenat2       OpKind = "openat2"         // openat2(2) with an open_how
	OpOpenByHandle  OpKind = "open_by_handle"  // open_by_handle_at(2): no pathname
	OpRead          OpKind = "read"            // read(2) a file start to end
	OpPread         OpKind = "pread"           // pread(2) at an offset
	OpWrite         OpKind = "write"           // write(2) a file
	OpSendfile      OpKind = "sendfile"        // sendfile(2) between two files
	OpCopyFileRange OpKind = "copy_file_range" // copy_file_range(2)
	OpMmapRead      OpKind = "mmap_read"       // mmap(PROT_READ) a file and read it
	OpMmapExec      OpKind = "mmap_exec"       // mmap(PROT_EXEC) a file
	OpRename        OpKind = "rename"          // rename(2)
	OpLink          OpKind = "link"            // link(2) / hard link
	OpUnlink        OpKind = "unlink"          // unlink(2)
	OpTruncate      OpKind = "truncate"        // truncate(2)
	OpFallocate     OpKind = "fallocate"       // fallocate(2)
	OpReflink       OpKind = "reflink"         // FICLONE reflink copy
	OpThreadReadDAG OpKind = "thread_readback" // write on thread A, read back on thread B
	OpForkNS        OpKind = "fork_ns"         // clone into a new pid/mount/user namespace, do I/O there
	OpChroot        OpKind = "chroot"          // chroot into a subtree and read inside it
	OpBindMount     OpKind = "bind_mount"      // bind mount, read through it
	OpOverlay       OpKind = "overlayfs"       // overlayfs mount, read a lower-layer file through merged
	OpExecScript    OpKind = "exec_script"     // exec a #! script
	OpExecThenDel   OpKind = "exec_then_del"   // exec a binary, then unlink it while it runs
	OpIOUringOpenat OpKind = "iouring_openat"  // IORING_OP_OPENAT
	OpIOUringRead   OpKind = "iouring_read"    // IORING_OP_READ
	OpIOUringWrite  OpKind = "iouring_write"   // IORING_OP_WRITE
)

// AllOpKinds is every kind the generator can emit. TestGenerateCoversEveryOpKind
// holds the generator to covering all of them, so a new kind added here that
// the generator never reaches fails the build rather than silently sitting
// untested.
var AllOpKinds = []OpKind{
	OpOpen, OpOpenat2, OpOpenByHandle, OpRead, OpPread, OpWrite, OpSendfile,
	OpCopyFileRange, OpMmapRead, OpMmapExec, OpRename, OpLink, OpUnlink,
	OpTruncate, OpFallocate, OpReflink, OpThreadReadDAG, OpForkNS, OpChroot,
	OpBindMount, OpOverlay, OpExecScript, OpExecThenDel, OpIOUringOpenat,
	OpIOUringRead, OpIOUringWrite,
}

// Via is the indirection through which an op touches the file. The kernel sees
// the same byte movement, but the tracer's hooks differ: a read through an
// io_uring SQE never crosses the read(2) entry the ptrace backend watches, and
// a store through a shared mapping never wakes fanotify. Via is what lets the
// oracle tell a genuine miss from a documented blind spot.
type Via int

const (
	ViaSyscall Via = iota // an ordinary syscall the tracer hooks
	ViaMmap               // a memory mapping (read or store through the map)
	ViaIOUring            // an io_uring submission
)

// Op is one operation in a generated program. Path/Src/Dst are workspace-root
// relative. Content is the exact bytes a write/exec op puts on disk, so the
// harness and the ground-truth recorder agree on the digest without a second
// read of the file.
type Op struct {
	Kind    OpKind
	Path    string
	Src     string
	Dst     string
	Content []byte
	Via     Via
	// Skipped is set on an effective op whose named mechanism the
	// environment refused (no CAP_SYS_ADMIN for a mount, no
	// CAP_DAC_READ_SEARCH for a handle open, an old kernel without openat2).
	// The refused read recorded no truth; a seeding write the op made before
	// the refusal did happen and stays in the truth.
	Skipped string `json:",omitempty"`
	// Fallback is set when the op's I/O really happened but through another
	// mechanism than its kind names (io_uring run as read(2)). The truth is
	// real; the named tracer surface was not exercised.
	Fallback string `json:",omitempty"`
}

// Exercised counts, per kind, the effective ops that ran as named: not
// skipped and not run through a fallback. It is the coverage a campaign may
// claim; the generated kinds overstate it whenever the environment refuses an
// op or a mechanism is not wired.
func Exercised(eff []Op) map[OpKind]int {
	out := map[OpKind]int{}
	for _, o := range eff {
		if o.Skipped == "" && o.Fallback == "" {
			out[o.Kind]++
		}
	}
	return out
}

// Program is a generated program: an ordered op list and the seed it came
// from. It is a flat list; namespace, thread and fork ops carry their effect
// in the single op (the harness runs the enclosed I/O), which keeps the
// program comparable, hashable and delta-debuggable as one sequence.
type Program struct {
	Seed int64
	Ops  []Op
}

// Flatten returns the program's ops in execution order.
func (p Program) Flatten() []Op { return p.Ops }

// GenConfig bounds generation.
type GenConfig struct {
	MaxOps int // upper bound on ops in the program (at least 1 is always emitted)
	// Exclude removes kinds from the draw. A campaign excludes the kinds
	// behind bugs it has already found, so they cannot mask a new bug that
	// produces the same finding kind in the same program.
	Exclude []OpKind
}

// Generate builds the deterministic program for a seed, or returns an error
// when cfg excludes every op kind. The same seed always
// yields the same program (TestGenerateIsDeterministic), which is what makes a
// finding replayable and the held-out seed range meaningful: a seed is the
// whole reproducer.
func Generate(seed int64, cfg GenConfig) (Program, error) {
	if cfg.MaxOps < 1 {
		cfg.MaxOps = 1
	}
	kinds := AllOpKinds
	if len(cfg.Exclude) > 0 {
		skip := map[OpKind]bool{}
		for _, k := range cfg.Exclude {
			skip[k] = true
		}
		kinds = nil
		for _, k := range AllOpKinds {
			if !skip[k] {
				kinds = append(kinds, k)
			}
		}
		if len(kinds) == 0 {
			return Program{}, errors.New("trfuzz: every op kind is excluded; nothing left to generate")
		}
	}
	r := rand.New(rand.NewSource(seed))
	n := r.Intn(cfg.MaxOps) + 1
	ops := make([]Op, 0, n)
	for i := 0; i < n; i++ {
		kind := kinds[r.Intn(len(kinds))]
		ops = append(ops, synthOp(r, kind, i))
	}
	return Program{Seed: seed, Ops: ops}, nil
}

// synthOp fills in an op of the given kind with deterministic paths and
// content drawn from r.
func synthOp(r *rand.Rand, kind OpKind, i int) Op {
	name := func(prefix string) string {
		return prefix + string(rune('a'+r.Intn(26))) + string(rune('0'+i%10))
	}
	op := Op{Kind: kind, Via: viaFor(kind)}
	switch kind {
	case OpRename, OpLink, OpSendfile, OpCopyFileRange, OpReflink:
		op.Src = name("s_")
		op.Dst = name("d_")
		op.Content = randBytes(r)
	case OpWrite, OpTruncate, OpFallocate, OpThreadReadDAG, OpIOUringWrite:
		op.Path = name("w_")
		op.Content = randBytes(r)
	case OpExecScript, OpExecThenDel, OpMmapExec:
		op.Path = name("x_")
		op.Content = []byte("#!/bin/sh\nexit 0\n")
	default:
		op.Path = name("r_")
		op.Content = randBytes(r)
	}
	return op
}

func randBytes(r *rand.Rand) []byte {
	b := make([]byte, 1+r.Intn(64))
	for i := range b {
		b[i] = byte('A' + r.Intn(26))
	}
	return b
}

// viaFor is the indirection a kind uses, so the oracle can reason about which
// gaps it can legitimately produce.
func viaFor(kind OpKind) Via {
	switch kind {
	case OpMmapRead, OpMmapExec:
		return ViaMmap
	case OpIOUringOpenat, OpIOUringRead, OpIOUringWrite:
		return ViaIOUring
	default:
		return ViaSyscall
	}
}

// FileEvent is one ground-truth file touch: the path (workspace-relative) and
// the sha256 of the exact bytes involved.
type FileEvent struct {
	Path string
	// Aliases are other names of the same file the tracer may legitimately
	// record: the source of a bind mount, the lower layer of an overlay, the
	// path inside a chroot. A match under any name still needs the digest.
	Aliases []string `json:",omitempty"`
	SHA256  string
	// Via is the mechanism THIS read used. The io_uring excuse is decided per
	// event: another op touching the same path through io_uring says nothing
	// about whether this read could be seen (Codex, #17538 r2).
	Via Via `json:",omitempty"`
}

func (e FileEvent) names() []string { return append([]string{e.Path}, e.Aliases...) }

// Truth is what the program actually did, recorded by the program itself over
// a side channel (an abstract unix socket / a pre-opened fd the harness holds)
// that the tracer does not count as build I/O. It is the oracle's reference.
type Truth struct {
	Reads  []FileEvent // files read, with content hash
	Writes []FileEvent // files written, with content hash
	Execs  []FileEvent // programs exec'd, with the program's content hash
}

// Observed is the tracer's account, parsed from the command-run attestation.
// Materials and Execs map a path to the sha256 digests recorded for it (an
// empty-string digest means recorded-but-undigested). Gaps is the coverage gap
// vocabulary the trace declared (trace_coverage.go kinds).
type Observed struct {
	Backend   string
	Materials map[string][]string
	Execs     map[string][]string
	Gaps      []string
	// Writes holds only the trace's written files (writtenFiles). A write is
	// judged against these alone: a read of the same path and bytes in
	// Materials says nothing about whether the write was recorded.
	Writes map[string][]string
	// WritesRecorded is how many written-file entries the trace carries in
	// all. Zero means the write tap recorded nothing on this run, so a write
	// missing from the trace says nothing about the tracer and is not judged.
	WritesRecorded int
}

// Normalize rewrites every recorded path to a clean absolute path, joining a
// relative one to workdir (cilock's -d). The harness records absolute paths, so
// without this a workspace file recorded relative would look missing.
func Normalize(obs Observed, workdir string) Observed {
	if abs, err := filepath.Abs(workdir); err == nil {
		workdir = abs
	}
	fix := func(m map[string][]string) map[string][]string {
		out := make(map[string][]string, len(m))
		for p, ds := range m {
			if !filepath.IsAbs(p) {
				p = filepath.Join(workdir, p)
			}
			p = filepath.Clean(p)
			out[p] = append(out[p], ds...)
		}
		return out
	}
	obs.Materials = fix(obs.Materials)
	obs.Execs = fix(obs.Execs)
	obs.Writes = fix(obs.Writes)
	return obs
}

// FindingKind names a divergence class.
type FindingKind string

const (
	// FindingMaterialMissing: a file the program read whose content digest is
	// absent from the trace, and no declared gap the program's ops justify
	// covers it. The #17394 shape (container write-then-read losing the
	// dependency's digest) lands here.
	FindingMaterialMissing FindingKind = "material-missing"
	// FindingExecUndigested: a program the build exec'd whose program digest is
	// missing from the trace. The #17398 shape (overlay #! exec) lands here.
	FindingExecUndigested FindingKind = "exec-undigested"
	// FindingUnjustifiedGap: the trace declared a material-loss gap that none
	// of the program's operations could have produced on this backend. The
	// tracer dropped something it was built to catch.
	FindingUnjustifiedGap FindingKind = "unjustified-gap"
	// FindingWriteMissing: a file the program wrote whose product/intermediate
	// digest is absent from the trace.
	FindingWriteMissing FindingKind = "write-missing"
)

// Finding is one divergence. Path is the file (or gap kind) it concerns;
// Detail carries the specifics for the reproducer write-up.
type Finding struct {
	Kind   FindingKind
	Path   string
	Detail string
}

// lossGaps are the coverage gaps that imply the trace may be missing a read,
// write or exec. A non-loss gap (fanotify-state-unknown, path-name-race) is
// evidence of a limit that lost no material and is never on its own a finding.
var lossGaps = map[string]bool{
	"opens-unhashed":               true,
	"opens-unrecorded":             true,
	"opens-unwitnessed":            true,
	"writers-unproven":             true,
	"events-dropped":               true,
	"fanotify-events-lost":         true,
	"events-rejected-by-userspace": true,
	"syscall-stops-lost":           true,
	"io-uring-untraced":            true,
	"execs-undigested":             true,
	"exec-cmdlines-unread":         true,
}

// gapJustified reports whether the program's ops can legitimately produce a
// declared loss gap on the observed backend. A plain read/write the tracer is
// built to catch never justifies a loss gap; an io_uring or exec op does
// justify the gap that documents that specific blind spot.
func gapJustified(gap string, ops []Op, backend string) bool {
	hasIOUring := false
	hasExec := false
	hasMmap := false
	for _, o := range ops {
		if o.Skipped != "" || o.Fallback != "" {
			continue // did not run as named: it cannot justify that mechanism's gap
		}
		switch {
		case o.Via == ViaIOUring:
			hasIOUring = true
		case o.Kind == OpExecScript || o.Kind == OpExecThenDel || o.Kind == OpMmapExec:
			hasExec = true
		}
		if o.Via == ViaMmap {
			hasMmap = true
		}
	}
	switch gap {
	case "io-uring-untraced":
		// Under ptrace, io_uring is a genuine blind spot. Under eBPF the
		// witness sees io-wq opens, so the gap documents a real limit either
		// way when the program used io_uring.
		return hasIOUring
	case "execs-undigested", "exec-cmdlines-unread":
		return hasExec
	case "fanotify-rewrite-window":
		return hasMmap
	default:
		// Every other loss gap (opens-unhashed, opens-unrecorded,
		// writers-unproven, events-dropped, …) means the tracer dropped an
		// ordinary operation it hooks. No op justifies that.
		return false
	}
}

// readExcused reports whether a missing read digest is excused by a justified
// loss gap that covers the mechanism the read used. An io_uring read under a
// justified io-uring-untraced gap is excused; an ordinary read is not excused
// by anything.
func readExcused(via Via, justified map[string]bool) bool {
	switch via {
	case ViaIOUring:
		return justified["io-uring-untraced"]
	default:
		return false
	}
}

// Diff compares the recorded Truth against the tracer's Observed account,
// using the program's ops to decide which divergences the program itself
// justifies. It returns one Finding per real divergence, materials first, then
// execs, then unjustified gaps, so a reproducer lists the data loss before the
// coverage bookkeeping. An empty result means the trace faithfully recorded
// everything the program did that the backend is built to see.
func Diff(truth Truth, obs Observed, ops []Op) []Finding {
	justified := map[string]bool{}
	for _, g := range obs.Gaps {
		if lossGaps[g] && gapJustified(g, ops, obs.Backend) {
			justified[g] = true
		}
	}
	var findings []Finding
	for _, e := range truth.Reads {
		if digestPresent(obs.Materials, e, e.SHA256) {
			continue
		}
		if readExcused(e.Via, justified) {
			continue
		}
		findings = append(findings, Finding{
			Kind: FindingMaterialMissing, Path: e.Path,
			Detail: "read file absent from materials with digest " + e.SHA256,
		})
	}
	for _, e := range truth.Writes {
		if obs.WritesRecorded == 0 {
			break // write tap inactive: nothing to judge writes against
		}
		if digestPresent(obs.Writes, e, e.SHA256) {
			continue
		}
		findings = append(findings, Finding{
			Kind: FindingWriteMissing, Path: e.Path,
			Detail: "written file absent from recorded outputs with digest " + e.SHA256,
		})
	}
	for _, e := range truth.Execs {
		if digestPresent(obs.Execs, e, e.SHA256) {
			continue
		}
		findings = append(findings, Finding{
			Kind: FindingExecUndigested, Path: e.Path,
			Detail: "exec'd program carries no digest; truth " + e.SHA256,
		})
	}
	// An unjustified loss gap is reported only when a truth file actually went
	// missing. A faithful (fixed) binary can declare a benign loss gap on its
	// own: opens-unhashed for a /proc read, writers-unproven that lost nothing
	// the program cared about. Those files are not in the program's truth, so
	// gating the gap finding on a real material or exec miss keeps a benign gap
	// from counting as a false positive on the held-out range, while still
	// surfacing the gap that corroborates a genuine loss (the #17394 shape:
	// opens-unhashed beside a dependency whose digest vanished).
	if hadMiss(findings) {
		for _, g := range obs.Gaps {
			if lossGaps[g] && !justified[g] {
				findings = append(findings, Finding{
					Kind: FindingUnjustifiedGap, Path: g,
					Detail: "trace declared loss gap " + g + " beside a missing truth file, and no operation justifies it",
				})
			}
		}
	}
	return findings
}

// hadMiss reports whether the findings so far include a real data loss (a
// missing material, written file, or exec digest), as opposed to only a gap.
func hadMiss(findings []Finding) bool {
	for _, f := range findings {
		switch f.Kind {
		case FindingMaterialMissing, FindingWriteMissing, FindingExecUndigested:
			return true
		}
	}
	return false
}

// digestPresent reports whether the file is recorded, under its path or any
// alias, with the given sha256. An empty digest (recorded but undigested) never
// matches, so a record without its digest cannot satisfy the truth.
func digestPresent(m map[string][]string, e FileEvent, sha string) bool {
	if sha == "" {
		return false
	}
	for _, name := range e.names() {
		for _, d := range m[name] {
			if d == sha {
				return true
			}
		}
	}
	return false
}

// Minimize delta-debugs ops down to a minimal subsequence that still makes
// fails return true (ddmin). It is how a multi-op finding becomes a small
// reproducer: the harness's "this program still diverges" predicate is handed
// to fails, and Minimize returns the fewest ops that keep it diverging.
func Minimize(ops []Op, fails func([]Op) bool) []Op {
	cur := ops
	n := 2
	for len(cur) >= 2 {
		chunk := (len(cur) + n - 1) / n
		reduced := false
		for start := 0; start < len(cur); start += chunk {
			end := start + chunk
			if end > len(cur) {
				end = len(cur)
			}
			complement := make([]Op, 0, len(cur)-(end-start))
			complement = append(complement, cur[:start]...)
			complement = append(complement, cur[end:]...)
			if len(complement) > 0 && fails(complement) {
				cur = complement
				n = max(n-1, 2)
				reduced = true
				break
			}
		}
		if !reduced {
			if n >= len(cur) {
				break
			}
			n = min(n*2, len(cur))
		}
	}
	return cur
}

// SortFindings puts findings in a stable order for reproducer write-ups (by
// kind, then path), so a reproducer reads the same way every time it is
// regenerated.
func SortFindings(f []Finding) {
	sort.SliceStable(f, func(i, j int) bool {
		if f[i].Kind != f[j].Kind {
			return f[i].Kind < f[j].Kind
		}
		return f[i].Path < f[j].Path
	})
}
