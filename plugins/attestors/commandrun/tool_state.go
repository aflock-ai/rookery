// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package commandrun

import (
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// Tool state: files a build toolchain keeps for itself, maps shared and
// rewrites from every process (counters). No digest binds such a file to
// what one process read, and its bytes never reach a product. cilock still
// cannot exempt one: the build sets the variables that place a toolchain's
// directory, and a program the build ships can sit at the toolchain's path,
// so nothing cilock observes tells the real toolchain from a stand-in.
// Every such open stays in opens-unhashed. What cilock does is name it, in
// summary.toolStateOpens, with the evidence a policy needs to admit it: the
// path, the file (dev, ino), the program that opened it and that program's
// digest, that the same process mapped the same file shared and writable,
// which is what keeping a counter is (the kernel grants such a mapping only
// on a file opened for writing, recordEBPFMappedWrite), and that every open
// of the path by that process asked for write access. The telemetry library
// opens a counter O_RDWR to map it; a tool reading a file as input
// (os.ReadFile, the compiler's -embedcfg or -importcfg) opens it read-only,
// even a counter the same process keeps, and such a read is not named. A policy that pins the toolchain's digest
// can then admit exactly those opens (docs/design/trace-coverage.md, "Tool
// state").

// toolStateRule is one named kind of tool state.
type toolStateRule struct {
	name string
	// match reports whether path is this kind's file for the program that
	// opened it (ProcessInfo.Program).
	match func(path, program string) bool
	// opener reports whether the program that made the open is one of the
	// toolchain's own (ProcessInfo.Program).
	opener func(program string) bool
}

// toolStateRules builds the rules from the build's environment (the wrapped
// command's, as cilock started it), so the directories are the ones the
// build's toolchain used. A variable the build changes for itself later is
// not seen; those files then stay a gap.
func toolStateRules(env []string) []toolStateRule {
	get := func(k string) string {
		v := ""
		for _, kv := range env {
			if name, val, ok := strings.Cut(kv, "="); ok && name == k {
				v = val // the last assignment wins, as getenv sees it
			}
		}
		return v
	}

	// go-telemetry: the go command and its tools (compile, asm, link, ...)
	// record usage counters in <telemetry dir>/local/*.count, files every
	// tool process maps shared and increments while it runs
	// (golang.org/x/telemetry counter files). They are written, never read
	// as input: no build output depends on their bytes. The directory is
	// GOTELEMETRYDIR when set, else os.UserConfigDir()/go/telemetry
	// ($XDG_CONFIG_HOME, else $HOME/.config). Only a file directly in its
	// local/ with a counter file's name counts (goCounterName); the mode
	// file, upload reports, any other *.count and anything else there stay
	// gaps.
	var teleDir string
	if d := absOrEmpty(get("GOTELEMETRYDIR")); d != "" {
		teleDir = d
	} else if x := absOrEmpty(get("XDG_CONFIG_HOME")); x != "" {
		teleDir = filepath.Join(x, "go", "telemetry")
	} else if home := absOrEmpty(get("HOME")); home != "" {
		teleDir = filepath.Join(home, ".config", "go", "telemetry")
	}

	return []toolStateRule{
		{name: "go-telemetry", match: func(p, program string) bool {
			return teleDir != "" && p == filepath.Clean(p) && filepath.Dir(p) == filepath.Join(teleDir, "local") && isGoCounterOf(filepath.Base(p), program)
		}, opener: isGoToolchainProgram},
	}
}

// goCounterName is the name x/telemetry gives a counter file:
// <program>@<program version>-<go version>-<goos>-<goarch>-<YYYY-MM-DD>.v1.count
// (golang.org/x/telemetry/internal/counter, file.go), e.g.
// compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count. A version is a
// Go release (go1.27, go1.27.4, go1.27rc1) or "devel", which x/telemetry
// writes for any other. The goos and goarch are runtime.GOOS and
// runtime.GOARCH of the program that keeps the file.
var goCounterName = regexp.MustCompile(`^([a-z0-9_]+)@(go[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:(?:rc|beta)[0-9]+)?|devel)-(go[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:(?:rc|beta)[0-9]+)?|devel)-([a-z0-9]+)-([a-z0-9]+)-[0-9]{4}-[0-9]{2}-[0-9]{2}\.v1\.count$`)

// isGoCounterOf reports whether name is the counter file program keeps: a
// toolchain program's version is its Go version (x/telemetry ProgramInfo,
// for a cmd/ program), and the file is named for the program that writes it,
// so compile keeps compile@..., never link@..., and for the platform the
// program runs as (goToolchainPlatform), so a linux_amd64 compile keeps a
// linux-amd64 counter, never a darwin-arm64 one (#25517).
func isGoCounterOf(name, program string) bool {
	m := goCounterName.FindStringSubmatch(name)
	if m == nil || m[2] != m[3] || m[1] != filepath.Base(program) {
		return false
	}
	goos, goarch, ok := goToolchainPlatform(program)
	return ok && m[4] == goos && m[5] == goarch
}

// goToolchainPlatform is the goos and goarch a toolchain program runs as: a
// tool's from the pkg/tool/<goos>_<goarch>/ directory the go command runs it
// from, the go command's (<GOROOT>/bin/go) the platform cilock itself runs
// on, which is the one a native go command was built for. A go command built
// for another platform (run under emulation) then keeps a counter no rule
// names, and its open stays the gap.
func goToolchainPlatform(program string) (goos, goarch string, ok bool) {
	dir := filepath.Dir(program)
	if filepath.Base(program) == "go" && filepath.Base(dir) == "bin" {
		return runtime.GOOS, runtime.GOARCH, true
	}
	goos, goarch, ok = strings.Cut(filepath.Base(dir), "_")
	return goos, goarch, ok && goos != "" && goarch != ""
}

// isGoToolchainProgram: the go command (<GOROOT>/bin/go) or a tool it runs
// from <GOROOT>/pkg/tool/<goos>_<goarch>/ (compile, asm, link, vet, ...).
func isGoToolchainProgram(p string) bool {
	if !filepath.IsAbs(p) || p != filepath.Clean(p) {
		return false
	}
	dir := filepath.Dir(p)
	if filepath.Base(p) == "go" && filepath.Base(dir) == "bin" {
		return true
	}
	return filepath.Base(filepath.Dir(dir)) == "tool" && filepath.Base(filepath.Dir(filepath.Dir(dir))) == "pkg"
}

// absOrEmpty is v when it is a clean absolute path, else "": a relative or
// unclean value names no fixed directory.
func absOrEmpty(v string) string {
	if v == "" || !filepath.IsAbs(v) {
		return ""
	}
	return filepath.Clean(v)
}

// mappedShared reports whether p mapped the file id names shared and
// writable. The open's id carries the ledger's generation and the mapping's
// the inode's, so only dev and ino are compared, as writeEvidence does; an
// open with no inode matches nothing.
func mappedShared(p *ProcessInfo, id fileID) bool {
	if id.ino == 0 {
		return false
	}
	for m := range p.mappedInodes {
		if m.dev == id.dev && m.ino == id.ino {
			return true
		}
	}
	return false
}

// ToolStateOpen is one file of a toolchain's own state that a process
// opened unhashed (summary.toolStateOpens). Count is how many UnhashedOpens
// entries it stands for; every one of them is also in
// diagnostics.unhashedOpensTotal. Both backends keep one entry per process
// and path of a file (eBPF recordEBPFOpenat folds a process's later opens
// into its first, ptrace unhashToolStateReads adds one), so Count is the
// number of processes that kept the file, never the number of opens: a
// process that opened its counter twice counts once (#25517).
type ToolStateOpen struct {
	// Kind names the rule (toolStateRule.name), e.g. "go-telemetry".
	Kind string `json:"kind"`
	Path string `json:"path"`
	// Dev and Ino are the opened file, the one the process mapped.
	Dev uint64 `json:"dev"`
	Ino uint64 `json:"ino"`
	// MappedSharedWritable: the opening process mapped this file shared and
	// writable. EveryOpenWritable: every open of the path by that process
	// asked for write access, so none was a read-only input read. Both are
	// always true; an open without them is not recorded here.
	MappedSharedWritable bool `json:"mappedSharedWritable"`
	EveryOpenWritable    bool `json:"everyOpenWritable"`
	// Opener is the program that made the open; OpenerDigest its exe digest
	// (ProcessInfo.ExeDigest, else ProgramDigest) and OpenerDigestSource
	// which one ("exe:<ExeDigestSource>" or "program"). Empty when the
	// tracer had neither; a policy can then admit nothing.
	Opener             string               `json:"opener"`
	OpenerDigest       cryptoutil.DigestSet `json:"openerDigest,omitempty"`
	OpenerDigestSource string               `json:"openerDigestSource,omitempty"`
	// Count: processes, not opens; see the type's doc.
	Count uint64 `json:"count"`
}

// collectToolStateOpens names every unhashed open a rule matches, made by
// that rule's toolchain in a process that mapped the file shared and
// writable. It changes nothing in the opens themselves: each stays counted
// in opens-unhashed. Opens of another kind (pseudo-filesystem,
// build-written) are not unhashed reads of a package file and are left out.
func collectToolStateOpens(processes []ProcessInfo, rules []toolStateRule) []ToolStateOpen {
	type key struct {
		kind, path, opener, digest string
		dev, ino                   uint64
	}
	idx := map[key]int{}
	var out []ToolStateOpen
	for i := range processes {
		p := &processes[i]
		dig, src := openerDigest(p)
		for j := range p.UnhashedOpens {
			u := &p.UnhashedOpens[j]
			if strings.HasPrefix(u.Reason, reasonPseudoFS) || strings.HasPrefix(u.Reason, reasonBuildWritten) {
				continue
			}
			for _, r := range rules {
				if !r.match(u.Path, p.Program) || !r.opener(p.Program) || !mappedShared(p, u.writer.id) || !everyOpenWritable(p, u) {
					continue
				}
				k := key{r.name, u.Path, p.Program, toolDigestKey(dig), u.writer.id.dev, u.writer.id.ino}
				if n, ok := idx[k]; ok {
					out[n].Count++
				} else {
					idx[k] = len(out)
					out = append(out, ToolStateOpen{Kind: r.name, Path: u.Path, Dev: k.dev, Ino: k.ino, MappedSharedWritable: true, EveryOpenWritable: true,
						Opener: p.Program, OpenerDigest: dig, OpenerDigestSource: src, Count: 1})
				}
				break
			}
		}
	}
	return out
}

// everyOpenWritable reports whether p opened path at least once, and every
// time with write access: as the eBPF tracer saw the opens
// (ProcessInfo.openOrder), else as the ptrace tracer recorded the opens that
// read (ProcessInfo.ReadEvents, keptFileOf), every one of them of the file
// the unhashed open and its mapping name. The read events speak only for an
// entry unhashToolStateReads made from them: an open ptrace left unhashed
// for another reason (a hash that failed) is not shown to be one of them. A
// process with no recorded open proves nothing.
func everyOpenWritable(p *ProcessInfo, u *UnhashedOpen) bool {
	opens := p.openOrder[u.Path]
	if len(opens) == 0 {
		if u.Reason != reasonToolStateKept {
			return false
		}
		kept, ok := keptFileOf(p, u.Path)
		return ok && kept.dev == u.writer.id.dev && kept.ino == u.writer.id.ino
	}
	for _, o := range opens {
		if !o.write {
			return false
		}
	}
	return true
}

// keptFileOf is the one file every ptrace read event of path by p reached,
// when every one of them asked for write access (ReadEvent.Write: an O_RDWR
// mode read from the registers) and named its inode. A read-only open, an
// open whose mode was assumed (openat2), an open of no known inode, or opens
// of two files at the path give none.
func keptFileOf(p *ProcessInfo, path string) (fileID, bool) {
	var id fileID
	for _, e := range p.ReadEvents {
		if e.Path != path {
			continue
		}
		if !e.Write || e.Ino == 0 || (id != fileID{} && (id.dev != e.Dev || id.ino != e.Ino)) {
			return fileID{}, false
		}
		id = fileID{dev: e.Dev, ino: e.Ino}
	}
	return id, id != fileID{}
}

// reasonToolStateKept is the unhashed-open reason the ptrace backend gives a
// file of tool state it had hashed at the open (unhashToolStateReads).
const reasonToolStateKept = "toolchain-kept: a toolchain program opened it read-write and mapped it shared and writable (ptrace); its open-time digest stays in openedFiles and is no material"

// unhashToolStateReads makes the ptrace backend's record of tool state what
// the eBPF backend's is (#25497). ptrace has no read tap: it hashes a file at
// an open that may read, so every Go tool's O_RDWR open of its telemetry
// counter became a digest, and the counter, rewritten by every tool process,
// a read conflict. The eBPF backend never hashes such an open (a store
// through a mapping is no read it taps) and leaves it in opens-unhashed.
//
// An open is taken back when a rule names its path and its program, and the
// process's every read event of the path asked for write access and reached
// one inode (keptFileOf), the inode the process mapped shared and writable
// (mappedShared). The identity is the inode the open's pinned descriptor
// reached and the kernel's mapping of it, never the name: a file put at the
// counter's path that the process did not map, or one it opened read-only
// even once, stays a material. A taken-back open keeps the digest ptrace took
// in the process's openedFiles, so the signed record loses no byte it
// observed: a stand-in at a toolchain path that reads input through the
// descriptor it maps is still on record with what it read. The path leaves
// TraceInputs (toolStateKeptPaths) and becomes an unhashed open, so cilock
// exempts nothing: it is the opens-unhashed gap, named in
// summary.toolStateOpens for a policy that pins the toolchain to admit.
func unhashToolStateReads(processes []ProcessInfo, rules []toolStateRule) {
	for i := range processes {
		p := &processes[i]
		var named []string
		for path, d := range p.OpenedFiles {
			if d != nil && slices.ContainsFunc(rules, func(r toolStateRule) bool { return r.opener(p.Program) && r.match(path, p.Program) }) {
				named = append(named, path)
			}
		}
		sort.Strings(named) // the evidence list's order is not the map's
		for _, path := range named {
			if slices.ContainsFunc(p.UnhashedOpens, func(u UnhashedOpen) bool { return u.Path == path }) {
				continue
			}
			id, ok := keptFileOf(p, path)
			if !ok || !mappedShared(p, id) {
				continue
			}
			p.UnhashedOpens = append(p.UnhashedOpens, UnhashedOpen{Path: path, Reason: reasonToolStateKept, writer: writerSnapshot{id: id}})
		}
	}
}

// toolStateKeptPaths are the paths whose open-time digest p keeps in
// OpenedFiles as tool state (unhashToolStateReads), read from the signed
// unhashed opens themselves, so a decoded record answers the same.
func toolStateKeptPaths(p *ProcessInfo) map[string]struct{} {
	var out map[string]struct{}
	for _, u := range p.UnhashedOpens {
		if u.Reason == reasonToolStateKept {
			if out == nil {
				out = make(map[string]struct{})
			}
			out[u.Path] = struct{}{}
		}
	}
	return out
}

// openerDigest is the process's exe digest, else its program digest.
func openerDigest(p *ProcessInfo) (cryptoutil.DigestSet, string) {
	if len(p.ExeDigest) > 0 {
		return p.ExeDigest, "exe:" + p.ExeDigestSource
	}
	if len(p.ProgramDigest) > 0 {
		return p.ProgramDigest, "program"
	}
	return nil, ""
}

// toolDigestKey is a stable string for a digest set, to group by it.
func toolDigestKey(ds cryptoutil.DigestSet) string {
	parts := make([]string, 0, len(ds))
	for k, v := range ds {
		parts = append(parts, fmt.Sprintf("%v=%s", k, v))
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// toolStateOpenCount is how many unhashed opens entries name.
func toolStateOpenCount(entries []ToolStateOpen) uint64 {
	var n uint64
	for _, e := range entries {
		n += e.Count
	}
	return n
}
