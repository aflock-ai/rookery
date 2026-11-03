// jade:ring merge-queue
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
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// Every kretprobe of the kprobe loop needs an fexit twin on the same symbol,
// or a pre-6.7 kernel leaves its skipped returns uncounted again. The open
// capture's own kretprobes (the native open family) are the ranks' business.
func TestEveryLoopKretprobeHasAnFexitTwin(t *testing.T) {
	spec := embeddedObjectSpecBothVariants(t)
	progs, syms := kprobeNamesFor(runtime.GOARCH)
	checked := 0
	for i, name := range progs {
		ps, ok := spec.Programs[name]
		if !ok || !strings.HasPrefix(name, "kretprobe_") || returnFexitSkips(runtime.GOARCH, syms[i]) {
			continue
		}
		checked++
		tw, ok := spec.Programs[returnFexitName(name)]
		if !ok {
			t.Errorf("%s (%s) has no fexit twin %s", name, ps.SectionName, returnFexitName(name))
			continue
		}
		if tw.SectionName != "fexit/"+syms[i] {
			t.Errorf("%s is %s, want fexit/%s", returnFexitName(name), tw.SectionName, syms[i])
		}
	}
	if checked == 0 {
		t.Fatal("no loop kretprobe in the embedded object")
	}
}

func TestReturnsByFexit(t *testing.T) {
	const v61, v511, v512, v67, v515 = 6<<16 | 1<<8, 5<<16 | 11<<8, 5<<16 | 12<<8, 6<<16 | 7<<8, 5<<16 | 15<<8
	for _, tc := range []struct {
		name     string
		goarch   string
		kver     uint32
		linkInfo bool
		want     bool
	}{
		{"debian12 6.1: kretprobe skips counted nowhere", "amd64", v61, false, true},
		{"5.12: first kernel with recursion_misses", "amd64", v512, false, true},
		{"5.11: a trampoline's skips not counted either", "amd64", v511, false, false},
		{"6.7: link info counts the kretprobe's misses", "amd64", v67, true, false},
		{"arm64 5.15: no trampolines before 6.0", "arm64", v515, false, false},
		{"arm64 6.1", "arm64", v61, false, true},
		{"unknown version", "amd64", 0, false, false},
	} {
		if got := returnsByFexit(tc.goarch, tc.kver, tc.linkInfo); got != tc.want {
			t.Errorf("%s: returnsByFexit = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPruneReturnFexits(t *testing.T) {
	spec := func() *cebpf.CollectionSpec {
		return &cebpf.CollectionSpec{Programs: map[string]*cebpf.ProgramSpec{
			"fexitret_unlinkat_x64":  {AttachTo: "__x64_sys_unlinkat"},
			"fexitret_fchmodat2_x64": {AttachTo: "__x64_sys_fchmodat2"},
			"fexitret_openat_ia32":   {AttachTo: "__ia32_compat_sys_openat"},
			"kretprobe_unlinkat_x64": {AttachTo: "__x64_sys_unlinkat"},
		}}
	}
	// 6.1 has no fchmodat2 (6.6), and this kernel has no ia32 emulation.
	btf := func(name string) (int, bool) {
		switch name {
		case "__x64_sys_unlinkat":
			return 1, true
		case "__ia32_compat_sys_openat":
			return 3, true // not the pt_regs wrapper the program expects
		}
		return 0, false
	}
	s := spec()
	pruneReturnFexits(s, true, btf)
	if !slices.Equal(sortedNames(s), []string{"fexitret_unlinkat_x64", "kretprobe_unlinkat_x64"}) {
		t.Errorf("wanted: kept %v, want the one twin whose wrapper is in BTF with one argument", sortedNames(s))
	}
	s = spec()
	pruneReturnFexits(s, false, btf)
	if !slices.Equal(sortedNames(s), []string{"kretprobe_unlinkat_x64"}) {
		t.Errorf("not wanted: kept %v, want every twin gone", sortedNames(s))
	}
}

func TestLoadWithReturnFexitFallbackDropsTheTwinsOnce(t *testing.T) {
	s := &cebpf.CollectionSpec{Programs: map[string]*cebpf.ProgramSpec{
		"fexitret_unlinkat_x64": {}, "fexitret_connect_x64": {}, "kretprobe_unlinkat_x64": {},
	}}
	calls := 0
	_, err := loadWithReturnFexitFallback(s, func(s *cebpf.CollectionSpec) (*cebpf.Collection, error) {
		calls++
		if _, ok := s.Programs["fexitret_connect_x64"]; ok {
			return nil, errors.New("program fexitret_connect_x64: load program: permission denied")
		}
		return nil, nil
	})
	if err != nil || calls != 2 || !slices.Equal(sortedNames(s), []string{"kretprobe_unlinkat_x64"}) {
		t.Errorf("err %v after %d loads, kept %v: want one retry without every fexit twin", err, calls, sortedNames(s))
	}
	other := errors.New("program kretprobe_unlinkat_x64: bad")
	calls = 0
	if _, err := loadWithReturnFexitFallback(s, func(*cebpf.CollectionSpec) (*cebpf.Collection, error) { calls++; return nil, other }); !errors.Is(err, other) || calls != 1 {
		t.Errorf("an error naming no twin: err %v after %d loads, want it returned at once", err, calls)
	}
}

func sortedNames(s *cebpf.CollectionSpec) []string {
	out := make([]string, 0, len(s.Programs))
	for n := range s.Programs {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// Without link info (before 6.7, forced here so every kernel with counting
// trampolines runs it), no return of the kprobe loop is left to tracefs or the
// PMU: each attaches as its fexit twin, ProbesMissed reads every one, and the
// return still records its event.
func TestReturnsWithoutLinkInfoAreFexitAndMeasured(t *testing.T) {
	if os.Getenv(openCaptureHelperEnv) != "" {
		t.Skip("helper process")
	}
	kver, err := unameKernelVersionCode()
	if err != nil || !returnsByFexit(runtime.GOARCH, kver, false) {
		t.Skipf("kernel %s has no trampolines that count their skipped runs", versionString(kver))
	}
	t.Setenv(tracingPreemptEnv, "0")
	prev := probeMissedFromLinkInfo
	probeMissedFromLinkInfo = func() bool { return false }
	t.Cleanup(func() { probeMissedFromLinkInfo = prev })
	c := openWithRank(t, "")
	if len(c.pmuReturns) != 0 {
		t.Errorf("%d return probes through the PMU; before 6.7 every kretprobe goes through tracefs", len(c.pmuReturns))
	}
	// A twin the loader pruned (pruneReturnFexits: the wrapper is not one
	// function of one argument in this kernel's BTF) leaves its kretprobe,
	// whose misses kprobe_profile counts; any other leftover is a twin that
	// should have attached.
	funcArgs := kernelFuncArgs()
	events := tracefsEventsOf(c.tracefsGroup)
	if len(events) != len(c.tracefsReturns) {
		t.Errorf("%d tracefs return probes but %d kprobe_events lines of group %s: %v", len(c.tracefsReturns), len(events), c.tracefsGroup, events)
	}
	for _, ev := range events {
		f := strings.Fields(ev)
		sym := f[len(f)-1]
		if n, ok := funcArgs(sym); !ok || n != 1 {
			t.Logf("%s stays a kretprobe: this kernel's BTF has no one-argument %s (%d, %v; %s)", sym, sym, n, ok, btfFuncsNamed(sym))
			continue
		}
		t.Errorf("%s is still a kretprobe (%s); its fexit twin should have attached", sym, ev)
	}
	returns := 0
	for _, p := range c.counted {
		if strings.HasPrefix(p.label, "return:") {
			returns++
		}
	}
	if returns == 0 {
		t.Error("no return of the kprobe loop is counted")
	}
	m := c.ProbesMissed()
	t.Logf("probes missed: %+v (%d returns counted)", m, returns)
	if m.ReturnsUnmeasured != 0 {
		t.Errorf("%d return probes unmeasured, want 0", m.ReturnsUnmeasured)
	}

	dir := t.TempDir()
	p := filepath.Join(dir, "fexitret-unlink")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	runHelper(t, "unlink-one", p)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		ev, err := c.Read()
		if err != nil || ev.FileOp == nil || filepath.Base(ev.FileOp.Path) != "fexitret-unlink" {
			continue
		}
		if ev.FileOp.Ret != 0 {
			t.Errorf("unlink event ret %d, want 0", ev.FileOp.Ret)
		}
		return
	}
	t.Error("no unlink event: the fexit return did not emit it")
}

// btfFuncsNamed describes the kernel BTF's functions named name, for a
// failure message.
func btfFuncsNamed(name string) string {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return "kernel BTF: " + err.Error()
	}
	types, err := spec.AnyTypesByName(name)
	if err != nil {
		return err.Error()
	}
	var out []string
	for _, ty := range types {
		if fn, ok := ty.(*btf.Func); ok {
			if proto, ok := fn.Type.(*btf.FuncProto); ok {
				out = append(out, fmt.Sprintf("func with %d params", len(proto.Params)))
				continue
			}
		}
		out = append(out, fmt.Sprintf("%T", ty))
	}
	return strings.Join(out, ", ")
}

// tracefsEventsOf is the kprobe_events lines of group's probes, so a failure
// names the returns that stayed kretprobes.
func tracefsEventsOf(group string) []string {
	var out []string
	for _, dir := range tracefsDirs {
		b, err := os.ReadFile(filepath.Join(dir, "kprobe_events"))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if group != "" && strings.Contains(line, ":"+group) {
				out = append(out, line)
			}
		}
		break
	}
	return out
}
