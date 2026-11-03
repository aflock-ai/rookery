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

package ebpf

import (
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// fakeLink is a link whose missed count the test sets through twinLinkMissed.
type fakeLink struct{ link.Link }

// Every registered program's skipped runs are counted and named: a
// trampoline program's recursion_misses, a twin's plus its link's missed
// count. A count that cannot be read is unmeasured, never zero.
func TestCountedMissesDeclaresEverySkippedRun(t *testing.T) {
	progs := map[*ebpf.Program]uint64{}
	a, b, k, broken := &ebpf.Program{}, &ebpf.Program{}, &ebpf.Program{}, &ebpf.Program{}
	progs[a], progs[b], progs[k] = 3, 2, 1
	origProg, origLink := progRecursionMisses, twinLinkMissed
	t.Cleanup(func() { progRecursionMisses, twinLinkMissed = origProg, origLink })
	progRecursionMisses = func(p *ebpf.Program) (uint64, error) {
		if p == broken {
			return 0, errors.New("no info")
		}
		return progs[p], nil
	}
	good, bad := &fakeLink{}, &fakeLink{}
	twinLinkMissed = func(l link.Link, _ bool) (uint64, bool) { return 4, l == good }

	c := &Consumer{kver: kver66, counted: []countedProg{
		{label: "tracing:fexit/vfs_write", prog: a},
		{label: "entry:__x64_sys_connect", prog: b},
		{label: "tracing:kprobe/__fput", prog: k, link: good},
		{label: "tracing:kprobe.session/vfs_open", prog: k, link: bad},
		{label: "tracing:tp_btf/sched_process_exec", prog: broken},
	}}
	var m ProbeMisses
	c.countedMisses(&m)
	if m.Missed != 3+2+5 {
		t.Errorf("Missed = %d, want 10", m.Missed)
	}
	want := map[string]uint64{"tracing:fexit/vfs_write": 3, "entry:__x64_sys_connect": 2, "tracing:kprobe/__fput": 5}
	if !maps.Equal(m.By, want) {
		t.Errorf("By = %v, want %v", m.By, want)
	}
	if m.ReturnsUnmeasured != 2 {
		t.Errorf("ReturnsUnmeasured = %d, want 2 (an unread link, an unread program)", m.ReturnsUnmeasured)
	}

	// Before 5.12 the kernel counts nothing: every program is unmeasured.
	c.kver = kver510
	m = ProbeMisses{}
	c.countedMisses(&m)
	if m.Missed != 0 || m.ReturnsUnmeasured != uint64(len(c.counted)) {
		t.Errorf("5.10: Missed %d unmeasured %d, want 0 and %d", m.Missed, m.ReturnsUnmeasured, len(c.counted))
	}
}

func TestTracingSection(t *testing.T) {
	for in, want := range map[string]string{
		"fexit_vfs_write":             "fexit/vfs_write",
		"fentry_security_path_rename": "fentry/security_path_rename",
		"tp_btf_sched_process_exec":   "tp_btf/sched_process_exec",
		"raw_tp_sched_process_fork":   "raw_tp/sched_process_fork",
		"kprobe___fput":               "kprobe___fput",
	} {
		if got := tracingSection(in); got != want {
			t.Errorf("tracingSection(%q) = %q, want %q", in, got, want)
		}
	}
}

// Every twin replaces a program the object has, attaches to the function
// that program does, and sits in a group a load failure can drop.
func TestTracingTwinsMatchTheirPrograms(t *testing.T) {
	spec := embeddedObjectSpecBothVariants(t)
	grouped := slices.Concat(twinGroups()...)
	for name, tw := range tracingTwins {
		orig, ok := spec.Programs[name]
		if !ok {
			t.Errorf("%s: no such program", name)
			continue
		}
		twin, ok := spec.Programs[tw.prog]
		if !ok {
			t.Errorf("%s: twin %s not in the object", name, tw.prog)
			continue
		}
		if twin.AttachTo != tw.target {
			t.Errorf("%s: section attaches to %s, the twin table says %s", tw.prog, twin.AttachTo, tw.target)
		}
		// A tracepoint's twin is a kprobe on a function handed what the
		// tracepoint is (the exec tracepoint's: finalize_exec); every other
		// twin attaches to the function its original does.
		if orig.AttachType != ebpf.AttachTraceRawTp && orig.AttachTo != tw.target {
			t.Errorf("%s attaches to %s, its twin to %s", name, orig.AttachTo, tw.target)
		}
		if twin.Type != ebpf.Kprobe {
			t.Errorf("%s: type %v, want a kprobe program", tw.prog, twin.Type)
		}
		if (tw.kind == twinSession) != (twin.AttachType == ebpf.AttachTraceKprobeSession) {
			t.Errorf("%s: kind %s but attach type %v", tw.prog, tw.kind, twin.AttachType)
		}
		if !slices.Contains(grouped, tw.prog) {
			t.Errorf("%s is in no twin group", tw.prog)
		}
	}
	spec2 := embeddedObjectSpecBothVariants(t)
	if g := twinGroupNamedIn(spec2, "load program ksession_vfs_write: invalid argument"); !slices.Contains(g, "ksession_vfs_write") || slices.Contains(g, "kprobe_security_file_open") {
		t.Errorf("a session twin's failure names group %v", g)
	}
	if g := twinGroupNamedIn(spec2, "load program fexit_vfs_write: invalid argument"); g != nil {
		t.Errorf("a trampoline program's failure names twin group %v", g)
	}
}

// A twin goes with its original, and a kprobe session only where the
// session kfuncs take the context (7.0 on).
func TestPruneTwins(t *testing.T) {
	args := func(cookieArgs int) func(string) (int, bool) {
		return func(name string) (int, bool) {
			if name == "bpf_session_cookie" {
				return cookieArgs, cookieArgs >= 0
			}
			return 1, true
		}
	}
	for _, tc := range []struct {
		name       string
		cookieArgs int
		sessions   bool
	}{{"7.0", 1, true}, {"6.12", 0, false}, {"6.6", -1, false}} {
		spec := embeddedObjectSpecBothVariants(t)
		delete(spec.Programs, "fexit_backing_file_write_iter") // a kernel before 6.8
		pruneTwins(spec, args(tc.cookieArgs))
		for orig, tw := range tracingTwins {
			_, kept := spec.Programs[tw.prog]
			want := orig != "fexit_backing_file_write_iter" && (tw.kind != twinSession || tc.sessions)
			if kept != want {
				t.Errorf("%s: %s kept=%v, want %v", tc.name, tw.prog, kept, want)
			}
		}
	}
}
