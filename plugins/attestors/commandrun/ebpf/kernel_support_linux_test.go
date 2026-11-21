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
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	cebpf "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func supportSpec() *cebpf.CollectionSpec {
	return &cebpf.CollectionSpec{
		Maps: map[string]*cebpf.MapSpec{
			"events":       {Name: "events", Type: cebpf.RingBuf},
			"task_storage": {Name: "task_storage", Type: cebpf.TaskStorage},
			"pids":         {Name: "pids", Type: cebpf.Hash},
		},
		Programs: map[string]*cebpf.ProgramSpec{
			"kprobe_openat": {Name: "kprobe_openat", Type: cebpf.Kprobe},
		},
	}
}

// RHEL 8's 4.18 has ring buffers backported but not BPF task storage (5.11):
// the probe names the map and its type, which is what the load error
// ("map create: invalid argument") cannot say (#15560).
func TestKernelLacksNamesEveryMapAndProgramTypeTheKernelRejects(t *testing.T) {
	haveMap := func(mt cebpf.MapType) error {
		if mt == cebpf.TaskStorage {
			return cebpf.ErrNotSupported
		}
		return nil
	}
	haveProg := func(pt cebpf.ProgramType) error { return nil }

	missing, err := kernelLacks(supportSpec(), haveMap, haveProg)
	if err != nil {
		t.Fatalf("inconclusive: %v", err)
	}
	if want := []string{"map task_storage (TaskStorage)"}; !reflect.DeepEqual(missing, want) {
		t.Fatalf("missing = %q, want %q", missing, want)
	}
}

func TestKernelLacksNothingOnAKernelThatHasEveryType(t *testing.T) {
	ok := func(cebpf.MapType) error { return nil }
	missing, err := kernelLacks(supportSpec(), ok, func(cebpf.ProgramType) error { return nil })
	if err != nil || len(missing) != 0 {
		t.Fatalf("missing=%q err=%v, want none", missing, err)
	}
}

// Only ErrNotSupported is a verdict. Any other probe error (EPERM on a runner
// without CAP_BPF, a memlock limit) says nothing about the kernel, so it is
// returned as inconclusive and never reported as a missing feature: a skip
// keyed on it would hide a privilege gap behind a kernel-feature reason.
func TestKernelLacksTreatsAnyOtherProbeErrorAsInconclusive(t *testing.T) {
	haveMap := func(mt cebpf.MapType) error {
		if mt == cebpf.TaskStorage {
			return unix.EPERM
		}
		return nil
	}
	haveProg := func(cebpf.ProgramType) error { return cebpf.ErrNotSupported }

	missing, err := kernelLacks(supportSpec(), haveMap, haveProg)
	if !errors.Is(err, unix.EPERM) {
		t.Fatalf("err = %v, want the EPERM probe error", err)
	}
	if want := []string{"program kprobe_openat (Kprobe)"}; !reflect.DeepEqual(missing, want) {
		t.Fatalf("missing = %q, want only the conclusive %q", missing, want)
	}
}

// An unprivileged runner (no CAP_BPF: every map create is EPERM, or EACCES
// under an LSM) proves nothing about the kernel. Nothing may come back as
// missing, so no caller can tell a customer "this kernel lacks
// task_storage" when the cause is privilege, and the probe is inconclusive.
func TestKernelLacksNamesNothingForAnUnprivilegedRunner(t *testing.T) {
	for _, errno := range []error{unix.EPERM, unix.EACCES} {
		haveMap := func(cebpf.MapType) error { return fmt.Errorf("map create: %w", errno) }
		haveProg := func(cebpf.ProgramType) error { return fmt.Errorf("load program: %w", errno) }
		missing, err := kernelLacks(supportSpec(), haveMap, haveProg)
		if len(missing) != 0 {
			t.Errorf("%v: reported %q missing; a privilege failure is not a kernel feature", errno, missing)
		}
		if !errors.Is(err, errno) {
			t.Errorf("%v: err = %v, want the inconclusive %v", errno, err, errno)
		}
	}
}

// The real probe on the running kernel over the embedded object. Wherever the
// object loads, it must report nothing missing; the kernel matrix runs this on
// every cell, RHEL 8 included, where it must name task_storage.
func TestKernelLacksOnThisKernelAgreesWithTheLoad(t *testing.T) {
	hasCaps, capEff := bpfLoadCapabilities()
	if !hasCaps {
		skipOrFailUnprivileged(t, "runner lacks CAP_SYS_ADMIN and CAP_BPF+CAP_PERFMON ("+capEff+")")
	}
	missing, err := KernelLacks()
	if err != nil && strings.HasPrefix(err.Error(), "remove memlock:") {
		// A container that may not raise RLIMIT_MEMLOCK cannot run the
		// tracer at all; that is the runner, not the kernel.
		skipOrFailUnprivileged(t, "cannot raise the memlock limit here: "+err.Error())
	}
	if err != nil {
		t.Fatalf("probe inconclusive with the capabilities present: %v", err)
	}
	coll, lerr := cebpf.NewCollection(embeddedObjectSpec(t))
	if lerr == nil {
		coll.Close()
		if len(missing) != 0 {
			t.Fatalf("the object loads, yet the probe says the kernel lacks %q", missing)
		}
		return
	}
	// A map the kernel refused to create must be one the probe names: that
	// is the RHEL 8 case, where the load says only "invalid argument".
	for name := range embeddedObjectSpec(t).Maps {
		if strings.Contains(lerr.Error(), "map "+name+": map create") && !slices.ContainsFunc(missing, func(m string) bool {
			return strings.HasPrefix(m, "map "+name+" (")
		}) {
			t.Fatalf("the kernel refused map %s (%v) but the probe names only %q", name, lerr, missing)
		}
	}
	t.Logf("load error %v; probe: missing %q", lerr, missing)
}

// On a kernel that charges BPF memory to the memory cgroup, removeMemlock
// changes nothing and cannot fail: a cilock run from file capabilities holds
// no CAP_SYS_RESOURCE to raise the hard limit with (#21644).
func TestRemoveMemlockLeavesTheLimitOnAMemcgKernel(t *testing.T) {
	v, err := unameKernelVersionCode()
	if err != nil {
		t.Fatal(err)
	}
	if v < memcgAccountingKernel {
		t.Skipf("kernel %#x predates memcg accounting for BPF", v)
	}
	var before, after unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &before); err != nil {
		t.Fatal(err)
	}
	if err := removeMemlock(); err != nil {
		t.Fatalf("removeMemlock on a memcg kernel: %v", err)
	}
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &after); err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatalf("RLIMIT_MEMLOCK changed from %+v to %+v", before, after)
	}
}
