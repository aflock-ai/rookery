// jade:ring local
// Copyright 2026 The Rookery Contributors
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

//go:build linux

// The I/O channel matrix: what the traced program reads must become a
// material and what it writes a product, or the trace must carry a gap that
// names the loss. testdata/chanio/ reads one input and writes two outputs
// (one in the workspace, one outside it) through exactly one channel; this
// test runs it under each tracer and classifies each side:
//
//	captured   material (or product) present with the file's digest
//	aliased    the digest is present, but only under another name (a hard
//	           link gone at exit, a /proc/self/fd link)
//	named      a gap detail or an unhashedOpens entry names the path
//	counted    a counted loss gap (ioLossGaps) the plain control run lacks
//	diag-only  only summary.fanotifyOnlyDigests holds it: hashed, in the
//	           predicate, but not a material and not a gap
//	declared   only a static, uncounted gap mentions the channel
//	wrong      present with a digest that is not the file's
//	silent     none of the above
//
// captured, named and counted pass. declared, wrong and silent fail, unless
// ioChannelPins pins the (tracer, channel) to its issue, which turns the
// failure into a skip naming the issue (never a pass). Every leaf logs one
// IOCHAN line, which docs/design/planned/io-channel-matrix.md tabulates.
//
// Run as root to cover every tracer (the kernel matrix does):
//
//	go test -run '^TestIOChannelMatrix$' -v ./plugins/attestors/commandrun

package commandrun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"golang.org/x/sys/unix"
)

// ioChannelPins maps "tracer/channel" to the issue that tracks its known
// silent loss. A pinned leaf that still loses skips with the issue number; a
// pinned leaf that captures passes (the loss did not reproduce on that kernel)
// and says so in its log.
var ioChannelPins = map[string]int{
	"ebpf/iouring":             15636,
	"fanotify/iouring":         15636,
	"auto-root/iouring":        15636,
	"ebpf/legacy-open":         15637,
	"fanotify/legacy-open":     15637,
	"auto-root/legacy-open":    15637,
	"ebpf/plain":               15639,
	"ebpf/readv-writev":        15639,
	"ebpf/sendfile":            15639,
	"ebpf/splice":              15639,
	"ebpf/tee":                 15639,
	"ebpf/copy-file-range":     15639,
	"ebpf/mmap-read":           15639,
	"ebpf/mmap-shared-write":   15639,
	"ebpf/inherited":           15638,
	"ebpf/inherited-mmap":      15638,
	"fanotify/inherited":       15638,
	"fanotify/inherited-mmap":  15638,
	"auto-root/inherited":      15638,
	"auto-root/inherited-mmap": 15638,
	"fanotify/hardlink":        15640,
	"auto-root/hardlink":       15640,
	"ebpf/open-by-handle":      15637,
	"fanotify/open-by-handle":  15637,
	"auto-root/open-by-handle": 15637,
	"ebpf/opath-proc-reopen":   15639,
	"ebpf/openat2":             15639,
	"ebpf/memfd-exec":          15639,
	"ebpf/iouring-fixed":       15639,
	"ebpf/rename-over":         15639,
}

type ioTracer struct {
	name string
	// setup configures the environment and probes for one tracer, or skips.
	setup func(t *testing.T)
}

var ioTracers = []ioTracer{
	// io_uring and openat2 allowed, so the matrix measures what the tracer
	// records of them; auto-nonroot keeps the defaults, which refuse both.
	{"ptrace", func(t *testing.T) {
		t.Setenv(EnvVarTraceMode, "ptrace")
		t.Setenv(EnvVarFanotify, "off")
		t.Setenv(EnvVarPtraceIOUring, "allow")
		t.Setenv(EnvVarPtraceOpenat2, "allow")
	}},
	{"ebpf", func(t *testing.T) {
		requireRootForIOChannel(t)
		t.Setenv(EnvVarTraceMode, "ebpf")
		t.Setenv(EnvVarFanotify, "off")
		skipIfNoEBPFCaps(t)
	}},
	// fanotify is not a tracer of its own: it runs beside the backend auto
	// mode picks (eBPF, or ptrace where eBPF cannot load) and is required here.
	{"fanotify", func(t *testing.T) {
		requireRootForIOChannel(t)
		t.Setenv(EnvVarTraceMode, "auto")
		t.Setenv(EnvVarFanotify, "1")
	}},
	{"auto-root", func(t *testing.T) {
		requireRootForIOChannel(t)
		t.Setenv(EnvVarTraceMode, "")
		t.Setenv(EnvVarFanotify, "")
	}},
	// What a non-root user gets from the defaults: eBPF and fanotify both
	// refuse (as their probes do without CAP_BPF / CAP_SYS_ADMIN) and auto mode
	// traces with ptrace. Run as root this simulates it (the tracee keeps root);
	// run as a plain user it is the real thing.
	{"auto-nonroot", func(t *testing.T) {
		t.Setenv(EnvVarTraceMode, "")
		t.Setenv(EnvVarFanotify, "")
		prevE, prevF := ebpfProbe, fanotifyProbe
		ebpfProbe = func() ebpfProbeResult {
			return ebpfProbeResult{bpfSyscallExists: true, mapCreateError: "operation not permitted (non-root, simulated)"}
		}
		fanotifyProbe = func(string) error { return errors.New("fanotify_init: operation not permitted (non-root, simulated)") }
		t.Cleanup(func() { ebpfProbe, fanotifyProbe = prevE, prevF })
	}},
}

func requireRootForIOChannel(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("io channel tracer needs root (eBPF / fanotify)")
	}
}

type ioChannel struct {
	name string
	// keyword is the word a static, uncounted gap uses to disclaim this
	// channel (trace_coverage.go ptraceUntracedSyscalls), if any does.
	keyword string
	// inherited: the test opens the files before the trace and passes fds.
	inherited bool
	// preCreate: outputs exist (with stale bytes) before the trace.
	preCreate bool
}

var ioChannels = []ioChannel{
	{name: "plain"},
	{name: "legacy-open"},
	{name: "readv-writev"},
	{name: "iouring", keyword: "io_uring"},
	{name: "iouring-fixed", keyword: "io_uring"},
	{name: "sendfile"},
	{name: "splice"},
	{name: "tee"},
	{name: "copy-file-range"},
	{name: "mmap-read"},
	{name: "mmap-shared-write"},
	{name: "opath-proc-reopen"},
	{name: "openat2"},
	{name: "open-by-handle", preCreate: true},
	{name: "memfd-exec", keyword: "execveat"},
	{name: "inherited", inherited: true},
	{name: "inherited-mmap", inherited: true},
	{name: "vfork-exec"},
	{name: "rename-over", preCreate: true},
	{name: "hardlink"},
	{name: "link-out"},
}

// ioLossGaps are the counted gap kinds that say events or opens were lost.
// Other counted kinds (path-name-unproven, which counts every unlink) say
// nothing about whether a material or product is missing.
var ioLossGaps = map[string]bool{
	GapEventsDropped: true, GapFanotifyEventsLost: true, GapOpensUnhashed: true,
	GapOpensUnrecorded: true, GapEventsRejected: true, GapProbeEventsMissed: true, GapOpenProbeMissed: true,
	GapSyscallStopsLost: true, GapIOUringUntraced: true,
}

const (
	ioCaptured = "captured"
	ioAliased  = "aliased"
	ioNamed    = "named"
	ioCounted  = "counted"
	ioDiagOnly = "diag-only"
	ioDeclared = "declared"
	ioWrong    = "wrong"
	ioSilent   = "silent"
)

func ioOutcomeOK(o string) bool {
	return o == ioCaptured || o == ioAliased || o == ioNamed || o == ioCounted
}

func TestIOChannelMatrix(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	bin := compileC(t, t.TempDir(), "chanio", chanioSource(t))
	for _, tr := range ioTracers {
		t.Run(tr.name, func(t *testing.T) {
			tr.setup(t)
			// Counted gaps the plain control carries are the tracer's
			// baseline, not evidence about a channel.
			var baseline *ioResult
			for _, ch := range ioChannels {
				t.Run(ch.name, func(t *testing.T) {
					res := runIOChannel(t, tr.name, bin, ch, baseline)
					if ch.name == "plain" {
						baseline = &res
					}
					res.report(t, tr.name, ch.name, baseline)
				})
			}
		})
	}
}

type ioResult struct {
	backend      string
	complete     string // summary.coverage.complete, or "absent"
	gapKinds     []string
	in           string
	out          string // workspace output
	outx         string // output outside the workspace
	countedKinds map[string]bool
	detail       []string
	// inheritedFiles is diagnostics.inheritedFiles, the files-inherited
	// gap's list.
	inheritedFiles []string
}

func (r ioResult) report(t *testing.T, tracer, channel string, control *ioResult) {
	t.Helper()
	// asControl: the coverage block is the plain control run's, so a policy
	// reading it cannot tell this run from one that lost nothing.
	asControl := "unknown"
	if control != nil {
		asControl = strconv.FormatBool(r.complete == control.complete && gapKindNames(r.gapKinds) == gapKindNames(control.gapKinds))
	}
	line := fmt.Sprintf("IOCHAN tracer=%s backend=%s channel=%s in=%s out=%s outx=%s complete=%s gaps=%s coverage-as-control=%s",
		tracer, r.backend, channel, r.in, r.out, r.outx, r.complete, strings.Join(r.gapKinds, ","), asControl)
	t.Log(line)
	for _, d := range r.detail {
		t.Log("  " + d)
	}
	if ioOutcomeOK(r.in) && ioOutcomeOK(r.out) && ioOutcomeOK(r.outx) {
		return
	}
	if r.complete == "true" {
		t.Logf("IOCHAN-COMPLETE-LIE tracer=%s channel=%s: the trace claims coverage.complete=true while losing I/O", tracer, channel)
	}
	if issue, ok := ioChannelPins[tracer+"/"+channel]; ok {
		t.Skipf("known silent loss, pinned by #%d: %s", issue, line)
	}
	t.Errorf("the trace lost this channel's I/O without a gap that names it: %s", line)
}

// runIOChannel runs chanio once under the configured tracer and classifies
// the input and both outputs.
func runIOChannel(t *testing.T, tracer, bin string, ch ioChannel, control *ioResult) ioResult {
	t.Helper()
	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	ext := filepath.Join(root, "ext")
	for _, d := range []string{ws, ext} {
		if err := os.MkdirAll(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	in := filepath.Join(ws, "input.bin")
	out := filepath.Join(ws, "output.bin")
	outx := filepath.Join(ext, "output.bin")
	content := ioChannelContent(tracer, ch.name)
	if err := os.WriteFile(in, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if ch.preCreate {
		for _, p := range []string{out, outx} {
			if err := os.WriteFile(p, []byte("stale bytes from before the trace\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	argv := []string{bin, ch.name, in, out, outx}
	if ch.inherited {
		argv = append(argv[:2], inheritIOFds(t, in, out, outx)...)
	}
	makeTraceeWorkspaceAccessible(bin)
	makeChainTraversable(ws)
	makeChainTraversable(ext)

	rc, attestErr := runIOChannelTraced(t, ws, argv)
	if attestErr != nil {
		var fe *fanotifyUnavailableError
		if errors.As(attestErr, &fe) {
			t.Skipf("fanotify unavailable here: %v", attestErr)
		}
	}
	if rc.ExitCode == 77 && rc.Summary != nil && rc.Summary.Diagnostics.PtraceIOUringDenied > 0 {
		t.Skipf("cilock refused io_uring (%s=deny), as a kernel without it would: %s", EnvVarPtraceIOUring, firstLine(rc.Stderr))
	}
	if rc.ExitCode == 77 {
		t.Skipf("io channel unsupported by this kernel: %s", firstLine(rc.Stderr))
	}
	if rc.ExitCode != 0 || attestErr != nil {
		t.Fatalf("chanio %s exited %d (%v): %s", ch.name, rc.ExitCode, attestErr, rc.Stderr)
	}
	want := ioSHA256(content)
	for _, p := range []string{out, outx} {
		b, err := os.ReadFile(p)
		if err != nil || ioSHA256(b) != want {
			t.Fatalf("chanio %s did not copy the input to %s (err %v)", ch.name, p, err)
		}
	}

	res := ioResult{countedKinds: map[string]bool{}}
	if rc.Summary != nil {
		res.backend = rc.Summary.TraceModeDetail
		res.inheritedFiles = rc.Summary.Diagnostics.InheritedFiles
	}
	var gapText []string
	var declared []string
	res.complete = "absent"
	if rc.Summary != nil && rc.Summary.Coverage != nil {
		res.complete = strconv.FormatBool(rc.Summary.Coverage.Complete)
		for _, g := range rc.Summary.Coverage.Gaps {
			if g.Count > 0 {
				res.gapKinds = append(res.gapKinds, fmt.Sprintf("%s:%d", g.Kind, g.Count))
			} else {
				res.gapKinds = append(res.gapKinds, g.Kind)
			}
			gapText = append(gapText, g.Detail)
			if g.Count > 0 && ioLossGaps[g.Kind] {
				res.countedKinds[g.Kind] = true
			} else if ch.keyword != "" && strings.Contains(g.Detail, ch.keyword) {
				declared = append(declared, g.Kind)
			}
		}
	}
	var newCounted []string
	for k := range res.countedKinds {
		if control == nil || !control.countedKinds[k] {
			newCounted = append(newCounted, k)
		}
	}
	sort.Strings(newCounted)
	unhashed := map[string]string{}
	for _, p := range rc.Processes {
		for _, u := range p.UnhashedOpens {
			unhashed[u.Path] = u.Reason
		}
	}
	classify := func(path string, have map[string]attestation.CaptureEntry) string {
		for _, p := range []string{path} {
			e, ok := have[p]
			if !ok {
				continue
			}
			if e.Digest == nil {
				// The product attestor hashes a nil-digest entry from the
				// file at attest time (fromCaptureEntries); a material has
				// no such fallback (TraceInputs omits nil digests).
				if b, err := os.ReadFile(p); err == nil && ioSHA256(b) == want {
					res.detail = append(res.detail, fmt.Sprintf("%s: %s, nil digest (hashed at attest)", p, e.Source))
					return ioCaptured
				}
				continue
			}
			if e.Digest["sha256"] == want {
				res.detail = append(res.detail, fmt.Sprintf("%s: %s", p, e.Source))
				return ioCaptured
			}
			res.detail = append(res.detail, fmt.Sprintf("%s: %s digest %s, file %s", p, e.Source, e.Digest["sha256"], want))
			return ioWrong
		}
		var others []string
		for p, e := range have {
			if p != path && p != in && p != out && p != outx && e.Digest["sha256"] == want {
				others = append(others, p)
			}
		}
		if len(others) > 0 {
			sort.Strings(others)
			res.detail = append(res.detail, fmt.Sprintf("%s: digest present only as %v", path, others))
			return ioAliased
		}
		for _, p := range []string{path} {
			if r, ok := unhashed[p]; ok {
				res.detail = append(res.detail, fmt.Sprintf("%s: unhashedOpens %q", p, r))
				return ioNamed
			}
			for _, g := range gapText {
				if strings.Contains(g, p) {
					return ioNamed
				}
			}
		}
		if len(newCounted) > 0 {
			res.detail = append(res.detail, fmt.Sprintf("%s: counted gaps %v", path, newCounted))
			return ioCounted
		}
		if rc.Summary != nil {
			if d, ok := rc.Summary.FanotifyOnlyDigests[path]; ok {
				res.detail = append(res.detail, fmt.Sprintf("%s: only in summary.fanotifyOnlyDigests (%.12s)", path, d))
				return ioDiagOnly
			}
		}
		if len(declared) > 0 {
			res.detail = append(res.detail, fmt.Sprintf("%s: only static gaps %v mention %q", path, declared, ch.keyword))
			return ioDeclared
		}
		return ioSilent
	}
	inputs := rc.TraceInputs()
	outputs := rc.TraceOutputs()
	res.in = classify(in, inputs)
	res.out = classify(out, outputs)
	res.outx = classify(outx, outputs)
	if !ioOutcomeOK(res.in) || !ioOutcomeOK(res.out) || !ioOutcomeOK(res.outx) {
		res.detail = append(res.detail, fmt.Sprintf("file sha256 %.12s", want),
			"materials under the test root: "+keysUnder(inputs, root),
			"products under the test root: "+keysUnder(outputs, root))
	}
	return res
}

// chanioSource is testdata/chanio/*.c concatenated in name order: the core
// with main and the registry first, then each file of channels.
func chanioSource(t *testing.T) string {
	t.Helper()
	files, err := filepath.Glob("testdata/chanio/*.c")
	if err != nil || len(files) == 0 {
		t.Fatalf("chanio sources: %v (%d files)", err, len(files))
	}
	sort.Strings(files)
	var b strings.Builder
	for _, f := range files {
		src, err := os.ReadFile(f) //nolint:gosec // a committed test fixture
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "#line 1 %q\n", filepath.Base(f))
		b.Write(src)
		b.WriteString("\n")
	}
	return b.String()
}

// runIOChannelTraced is runAutoTraced with cache classification off: the
// fixtures live under TMPDIR, which the default cache patterns skip.
func runIOChannelTraced(t *testing.T, ws string, argv []string) (*CommandRun, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), autoTracedDeadline)
	defer cancel()
	actx, err := attestation.NewContext("io-channel-matrix",
		[]attestation.Attestor{},
		attestation.WithContext(ctx),
		attestation.WithWorkingDir(ws),
		attestation.WithHashes(defaultHashes()),
		attestation.WithCachePatternOptions(attestation.CachePatternOptions{
			DisableDefaults:    true,
			DisableSystemQuery: true,
		}),
	)
	if err != nil {
		t.Fatalf("attestation ctx: %v", err)
	}
	rc := New(WithCommand(argv), WithTracing(true), WithSilent(true), WithIgnoreExitCode(true))
	err = rc.Attest(actx)
	if ctx.Err() != nil {
		t.Fatalf("traced chanio did not finish within %s: %v", autoTracedDeadline, err)
	}
	return rc, err
}

// inheritIOFds opens the input and both outputs in this process without
// O_CLOEXEC, so the traced child inherits them: descriptors opened before the
// trace began (#15586). It returns their numbers as chanio's arguments.
func inheritIOFds(t *testing.T, in, out, outx string) []string {
	t.Helper()
	open := func(p string, flags int) string {
		fd, err := unix.Open(p, flags, 0o644)
		if err != nil {
			t.Fatalf("open %s: %v", p, err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		return strconv.Itoa(fd)
	}
	return []string{
		open(in, unix.O_RDONLY),
		open(out, unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC),
		open(outx, unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC),
	}
}

// ioChannelContent is 96 KiB plus a tail, unique per run so no digest can
// match a file another leaf wrote.
func ioChannelContent(tracer, channel string) []byte {
	seed := fmt.Sprintf("io-channel-matrix %s %s\n", tracer, channel)
	b := make([]byte, 0, 96*1024+len(seed))
	for len(b) < 96*1024 {
		b = append(b, seed...)
	}
	return append(b, "tail\n"...)
}

func ioSHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// gapKindNames drops the counts: a policy that reads which gap kinds are
// present, the stable vocabulary, sees the same set.
func gapKindNames(gs []string) string {
	names := make([]string, 0, len(gs))
	for _, g := range gs {
		names = append(names, strings.SplitN(g, ":", 2)[0])
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

func keysUnder(m map[string]attestation.CaptureEntry, root string) string {
	var ks []string
	for k, e := range m {
		if strings.HasPrefix(k, root) {
			ks = append(ks, fmt.Sprintf("%s(%s %.12s)", strings.TrimPrefix(k, root), e.Source, e.Digest["sha256"]))
		}
	}
	sort.Strings(ks)
	return fmt.Sprint(ks)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
