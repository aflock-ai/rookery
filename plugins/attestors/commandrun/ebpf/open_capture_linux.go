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

package ebpf

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// openCaptureLink is one attached open-capture program: its kernel symbol or
// tracepoint, and whether it is the exit side, whose misses are lost opens.
type openCaptureLink struct {
	name, sym string
	exit      bool
	prog      *ebpf.Program
	link      link.Link
}

// covers reports whether the chosen rank already records the syscall of sym,
// so its kprobe pair must not attach beside it. Rank 2 sees every native
// open-family syscall number, and no ia32 (TS_COMPAT) task's
// (raw_tp_native_syscall), so it covers the native wrappers only and the
// ia32 entries keep their kprobe pairs (#16213). Rank 1 covers only the
// wrappers it hooked.
func (oc OpenCapture) covers(sym string) bool {
	switch oc.Rank {
	case openCaptureRawTp:
		native := strings.HasPrefix(sym, "__x64_sys_") || strings.HasPrefix(sym, "__arm64_sys_")
		return native && openFamilySyscalls[syscallOfSymbol(sym)]
	case openCaptureFexit:
		for _, s := range oc.Symbols {
			if s == sym {
				return true
			}
		}
	}
	return false
}

// pruneOpenCapture deletes from spec the fentry/fexit open programs this
// kernel cannot load: a tracing program whose target is not in BTF with the
// prototype it expects, or an arch and version without trampolines, fails the
// whole collection load, not just its own attach. The planner reads the same
// facts (fexitSymbols), so what stays loadable is what it will try.
//
// A forced lower rank (CILOCK_OPEN_CAPTURE) never loads the ranks above it:
// their programs are not attached, and one of them failing to load would
// stop the forced rank from running at all.
func pruneOpenCapture(spec *ebpf.CollectionSpec, goarch string, kver uint32, funcArgs func(string) (int, bool), forced string) {
	if forced == "2" || forced == "3" {
		dropOpenCaptureRank(spec, goarch, openCaptureFexit)
	}
	if forced == "3" {
		dropOpenCaptureRank(spec, goarch, openCaptureRawTp)
	}
	syms, why := fexitSymbols(goarch, kver, funcArgs)
	keep := map[string]bool{}
	for _, s := range syms {
		keep[s] = true
	}
	for _, p := range openCaptureProgramsFor(goarch) {
		if why == "" && keep[p.sym] {
			continue
		}
		delete(spec.Programs, p.fentry)
		delete(spec.Programs, p.fexit)
	}
}

func dropOpenCaptureRank(spec *ebpf.CollectionSpec, goarch string, rank int) {
	for _, name := range openCaptureProgramNames(goarch, rank) {
		delete(spec.Programs, name)
	}
}

// openCaptureRankInError is the rank whose program the load error names, or
// 0. The error text is the only thing the kernel hands back about which
// program the verifier or the trampoline refused.
func openCaptureRankInError(goarch string, err error) int {
	if err == nil {
		return 0
	}
	text := verboseErr(err)
	for _, rank := range []int{openCaptureFexit, openCaptureRawTp} {
		for _, name := range openCaptureProgramNames(goarch, rank) {
			if strings.Contains(text, name) {
				return rank
			}
		}
	}
	return 0
}

// loadWithOpenCaptureFallback loads the collection; when the load fails on an
// open-capture program (a kernel whose BTF names the wrapper but whose
// trampoline refuses it, say), that rank's programs are dropped and the load
// is tried again, so the planner falls through to the next rank with the
// reason recorded instead of the whole tracer failing to start. A forced rank
// whose programs are dropped this way fails at attach, as it must.
func loadWithOpenCaptureFallback(spec *ebpf.CollectionSpec, load func(*ebpf.CollectionSpec) (*ebpf.Collection, error)) (*ebpf.Collection, error) {
	for range 2 {
		coll, err := load(spec)
		if err == nil {
			return coll, nil
		}
		rank := openCaptureRankInError(runtime.GOARCH, err)
		if rank == 0 {
			return nil, err
		}
		fmt.Fprintf(os.Stderr, "cilock-ebpf: the %s open-capture programs did not load (%s); loading without them\n",
			openCaptureMechanism[rank], firstLine(verboseErr(err)))
		dropOpenCaptureRank(spec, runtime.GOARCH, rank)
	}
	return load(spec)
}

// attachOpenCapture chooses and attaches the open capture mechanism. The
// kprobe loop in Open runs afterwards and skips the open-family kprobes when a
// better rank attached, so one open is never recorded twice.
func (c *Consumer) attachOpenCapture(coll *ebpf.Collection, funcArgs func(string) (int, bool), kver uint32) error {
	var links []openCaptureLink
	rank, tried, err := planOpenCapture(openCaptureInput{
		forced:   os.Getenv(openCaptureEnv),
		goarch:   runtime.GOARCH,
		kver:     kver,
		funcArgs: funcArgs,
		preempt:  c.preempt,
		attach: func(rank int, syms []string) error {
			var err error
			switch rank {
			case openCaptureFexit:
				links, err = attachFexitOpen(coll, runtime.GOARCH, syms, c.attachTracingProg)
			case openCaptureRawTp:
				links, err = attachRawTpOpen(coll)
			}
			return err
		},
	})
	if err != nil {
		return err
	}
	c.openLinks = links
	for _, l := range links {
		c.links = append(c.links, l.link)
	}
	c.openCapture = OpenCapture{
		Rank:           rank,
		Mechanism:      openCaptureMechanism[rank],
		Forced:         os.Getenv(openCaptureEnv) != "",
		TriedAndFailed: tried,
	}
	switch rank {
	case openCaptureFexit, openCaptureRawTp:
		seen := map[string]bool{}
		for _, l := range links {
			if !seen[l.sym] {
				seen[l.sym] = true
				c.openCapture.Symbols = append(c.openCapture.Symbols, l.sym)
			}
		}
		sort.Strings(c.openCapture.Symbols)
		c.openCapture.MissSource = "none"
		if versionReportsRecursionMisses(kver) {
			c.openCapture.MissSource = "prog-info"
		}
	case openCaptureKretprobe:
		// Symbols and MissSource are filled by Open once its kprobe loop has
		// attached the return probes.
		c.openCapture.MaxActive = kretprobeMaxActive
	}
	return nil
}

// attachFexitOpen attaches the fentry then the fexit of every wrapper in syms.
// All or nothing: a pair that half-attached would record entries with no exit
// or exits with no window, so one failure detaches the rank.
func attachFexitOpen(coll *ebpf.Collection, goarch string, syms []string, attach func(*ebpf.Program) (link.Link, error)) ([]openCaptureLink, error) {
	want := map[string]bool{}
	for _, s := range syms {
		want[s] = true
	}
	links := make([]openCaptureLink, 0, 2*len(syms))
	fail := func(err error) ([]openCaptureLink, error) {
		for _, l := range links {
			_ = l.link.Close()
		}
		return nil, err
	}
	for _, exit := range []bool{false, true} {
		for _, p := range openCaptureProgramsFor(goarch) {
			if !want[p.sym] {
				continue
			}
			name := p.fentry
			if exit {
				name = p.fexit
			}
			prog, ok := coll.Programs[name]
			if !ok {
				return fail(fmt.Errorf("program %s is not in the BPF object", name))
			}
			l, err := attach(prog)
			if err != nil {
				return fail(fmt.Errorf("%s: %s", name, verboseErr(err)))
			}
			links = append(links, openCaptureLink{name: name, sym: p.sym, exit: exit, prog: prog, link: l})
		}
	}
	return links, nil
}

// attachRawTpOpen attaches the sys_enter and sys_exit programs, both or
// neither.
func attachRawTpOpen(coll *ebpf.Collection) ([]openCaptureLink, error) {
	links := make([]openCaptureLink, 0, 2)
	for _, tp := range []struct {
		name, tracepoint string
		exit             bool
	}{{rawTpSysEnterProgram, "sys_enter", false}, {rawTpSysExitProgram, "sys_exit", true}} {
		prog, ok := coll.Programs[tp.name]
		if !ok {
			for _, l := range links {
				_ = l.link.Close()
			}
			return nil, fmt.Errorf("program %s is not in the BPF object", tp.name)
		}
		l, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: tp.tracepoint, Program: prog})
		if err != nil {
			for _, l := range links {
				_ = l.link.Close()
			}
			return nil, fmt.Errorf("%s: %s", tp.name, verboseErr(err))
		}
		links = append(links, openCaptureLink{name: tp.name, sym: tp.tracepoint, exit: tp.exit, prog: prog, link: l})
	}
	return links, nil
}

// programRecursionMisses reads a program's recursion_misses: how many times
// the kernel skipped it because it was already running on that CPU. A
// variable so a test can fake the kernel.
var programRecursionMisses = func(l openCaptureLink) (uint64, error) {
	st, err := l.prog.Stats()
	if err != nil {
		return 0, err
	}
	return st.RecursionMisses, nil
}

// openCaptureMisses adds the open-capture programs' misses to m. An exit-side
// miss is a lost open; an entry-side miss only costs the exit its window (the
// exit still emits, from the registers), so it is listed, not counted as
// lost. Before Linux 5.12 the kernel keeps no such count, so each program is
// one more probe whose misses are unmeasured.
func (c *Consumer) openCaptureMisses(m *ProbeMisses) {
	if c.openCapture.Rank != openCaptureFexit && c.openCapture.Rank != openCaptureRawTp {
		return
	}
	for _, l := range c.openLinks {
		unmeasured := &m.EntriesUnmeasured
		if l.exit {
			unmeasured = &m.ReturnsUnmeasured
		}
		if !versionReportsRecursionMisses(c.kver) {
			*unmeasured++
			continue
		}
		n, err := programRecursionMisses(l)
		if err != nil {
			*unmeasured++
			continue
		}
		if l.exit {
			m.Missed += n
			m.addBy("exit:"+l.sym, n)
			continue
		}
		if n > 0 {
			if m.EntryMissesByProgram == nil {
				m.EntryMissesByProgram = map[string]uint64{}
			}
			m.EntryMissesByProgram["entry:"+l.sym] += n
		}
	}
}

// OpenCapture is how this consumer captures opens.
func (c *Consumer) OpenCapture() OpenCapture {
	if c == nil {
		return OpenCapture{}
	}
	return c.openCapture
}

// OpenCaptureCounters sums the BPF-side open-capture counters over CPUs. A
// consumer without the map (an object built before it) reports an error, not
// zeros.
func (c *Consumer) OpenCaptureCounters() (OpenCaptureCounters, error) {
	var out OpenCaptureCounters
	if c == nil || c.coll == nil {
		return out, fmt.Errorf("no BPF collection")
	}
	m, ok := c.coll.Maps["open_capture_counters"]
	if !ok {
		return out, fmt.Errorf("open_capture_counters map not in the BPF object")
	}
	sum := func(key uint32) (uint64, error) {
		var per []uint64
		var err error
		c.mapCmd(func() { err = m.Lookup(key, &per) })
		if err != nil {
			return 0, fmt.Errorf("open_capture_counters[%d]: %w", key, err)
		}
		var n uint64
		for _, v := range per {
			n += v
		}
		return n, nil
	}
	var err error
	if out.ExitNoEntry, err = sum(0); err != nil {
		return out, err
	}
	if out.InflightFail, err = sum(1); err != nil {
		return out, err
	}
	if out.Emitted, err = sum(2); err != nil {
		return out, err
	}
	if out.ScratchFail, err = sum(3); err != nil {
		return out, err
	}
	if out.X32Opens, err = sum(4); err != nil {
		return out, err
	}
	return out, nil
}
