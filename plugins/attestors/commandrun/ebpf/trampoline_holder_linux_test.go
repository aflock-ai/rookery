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

package ebpf

import (
	"bytes"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
)

// trampolineHolderEnv names the file whose appearance stops the holder. The
// kernel matrix's fast mode sets it (jade/internal/kernelmatrix, RunScript).
const trampolineHolderEnv = "KMX_TRAMPOLINE_HOLDER_STOP"

// TestKernelMatrixTrampolineHolder is not a test: it is the kernel matrix's
// fast mode, run beside the cell's real passes. On Linux 6.1 and 6.8 every
// fentry/fexit trampoline create and destroy waits ~100 ms of RCU Tasks, one
// after another (#17131), and every traced test creates and destroys ~65.
// The holder puts a no-op fexit on each function that gets a direct trampoline
// as soon as it appears, so the tests' own attaches and detaches modify a
// trampoline that already exists (~5 ms) instead.
//
// It changes kernel timing under the tests, so only the pre-merge tier runs
// with it; the nightly and the release run without (kernel-matrix.yml).
// It closes its links itself, while the guest is alive: releasing them in an
// exit path while a pid namespace is torn down deadlocks RCU Tasks before 6.9
// (openpacketcore/openpacketcore-sdk#1236).
func TestKernelMatrixTrampolineHolder(t *testing.T) {
	stop := os.Getenv(trampolineHolderEnv)
	if stop == "" {
		t.Skip("the kernel matrix's fast-mode holder; runs only when " + trampolineHolderEnv + " is set")
	}
	held := map[string]link.Link{}
	failed := map[string]string{}
	defer func() {
		start := time.Now()
		for _, l := range held {
			_ = l.Close()
		}
		for _, r := range holderRows(len(held), len(failed), time.Since(start)) {
			fmt.Println(r)
		}
		names := make([]string, 0, len(failed))
		for fn := range failed {
			names = append(names, fn)
		}
		slices.Sort(names)
		for _, fn := range names {
			t.Logf("not held: %s: %s", fn, failed[fn])
		}
	}()
	// Every trampoline the tracer's object can ask for, held before the first
	// pass. Polling alone held 30 functions on 6.1 (run 42061252824), about
	// half: a test's trampoline came and went between polls. The poll below
	// stays as a backstop for one the object does not name.
	targets, err := tracingTargets(bpfObjBytes)
	if err != nil {
		t.Logf("read the tracer's object: %v", err)
	}
	for _, fn := range targets {
		if l, err := holdFunction(fn); err != nil {
			failed[fn] = err.Error()
		} else {
			held[fn] = l
		}
	}
	for {
		if _, err := os.Stat(stop); err == nil {
			return
		}
		raw, err := os.ReadFile("/sys/kernel/tracing/enabled_functions")
		if err != nil {
			t.Logf("enabled_functions: %v", err)
			return
		}
		for _, fn := range directTrampolineFunctions(string(raw)) {
			if _, ok := held[fn]; ok {
				continue
			}
			if _, ok := failed[fn]; ok {
				continue
			}
			l, err := holdFunction(fn)
			if err != nil {
				failed[fn] = err.Error()
				continue
			}
			held[fn] = l
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// directTrampolineFunctions lists the functions in an enabled_functions dump
// that have a BPF trampoline: ftrace marks a direct call with " D " and names
// the trampoline after "direct-->" (or "tramp:" on older kernels).
func directTrampolineFunctions(dump string) []string {
	var fns []string
	for _, line := range strings.Split(dump, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if !strings.Contains(line, " D ") && !strings.Contains(line, "direct-->") {
			continue
		}
		if !slices.Contains(fns, f[0]) {
			fns = append(fns, f[0])
		}
	}
	return fns
}

// tracingTargets lists, once each, the kernel functions the object's
// fentry, fexit and fmod_ret programs attach to.
func tracingTargets(obj []byte) ([]string, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
	if err != nil {
		return nil, err
	}
	var fns []string
	for _, p := range spec.Programs {
		if p.Type != ebpf.Tracing || p.AttachTo == "" {
			continue
		}
		switch p.AttachType {
		case ebpf.AttachTraceFEntry, ebpf.AttachTraceFExit, ebpf.AttachModifyReturn:
			if !slices.Contains(fns, p.AttachTo) {
				fns = append(fns, p.AttachTo)
			}
		}
	}
	slices.Sort(fns)
	return fns, nil
}

func holdFunction(fn string) (link.Link, error) {
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFExit, AttachTo: fn,
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}, License: "GPL",
	})
	if err != nil {
		return nil, err
	}
	defer p.Close() // the link holds the program
	return link.AttachTracing(link.TracingOptions{Program: p})
}

// holderRows is the kernel-matrix table of what the fast-mode holder kept
// alive, and what closing it cost at the end.
func holderRows(held, failed int, closeTime time.Duration) []string {
	return []string{
		"kmx-table: trampoline-holder: functions held | could not hold | close ms",
		fmt.Sprintf("kmx-table: trampoline-holder: %d | %d | %d", held, failed, closeTime.Milliseconds()),
	}
}

func TestDirectTrampolineFunctions(t *testing.T) {
	dump := "vfs_read (1) R   D   \ttramp: 0xffffffffc0123000 (call_direct_funcs+0x0/0x20) ->bpf_trampoline_6442+0x0/0x10\n" +
		"vfs_write (2) R   D   direct-->bpf_trampoline_6443\n" +
		"do_sys_openat2 (1)    R            \ttramp: ftrace_regs_caller+0x0/0x65 (kprobe_ftrace_handler+0x0/0x1a0)\n" +
		"vfs_read (1) R   D   direct-->bpf_trampoline_6442\n" +
		"\n"
	got := directTrampolineFunctions(dump)
	want := []string{"vfs_read", "vfs_write"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q (a kprobe's ftrace caller is not a direct trampoline)", got, want)
	}
	// The tracer's own object names the trampolines the holder keeps.
	fns, err := tracingTargets(bpfObjBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(fns) < 20 || !slices.Contains(fns, "vfs_write") {
		t.Fatalf("tracingTargets found %d functions (%v); the tracer hooks dozens, vfs_write among them", len(fns), fns)
	}
	rows := holderRows(70, 2, 345*time.Millisecond)
	if rows[1] != "kmx-table: trampoline-holder: 70 | 2 | 345" {
		t.Fatalf("row %q", rows[1])
	}
}
