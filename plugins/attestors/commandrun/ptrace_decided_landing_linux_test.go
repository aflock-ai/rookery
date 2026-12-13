// jade:ring local
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

package commandrun

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

// A descriptor's link and an image's link are landed on off the stop
// thread even once decided kernel-served: the object behind the link can
// change between the decision and the landing (a sibling's dup2 onto the
// number, a sibling thread's execve). With no landing thread to be had the
// landing is not run on the calling thread: the link is answered served, a
// counted gap (#24684).
func TestADecidedLinkIsNotLandedOnByTheCallingThread(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "kernel")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	sleeper := startSleeper(t, testBinary(t))
	links := []string{
		fmt.Sprintf("/proc/self/fd/%d", f.Fd()),
		fmt.Sprintf("/proc/%d/exe", sleeper),
	}
	// Every link first lands and is pinned when a landing thread is free.
	for _, link := range links {
		pin, ok, served := pinKernelServed(os.Getpid(), link)
		if !ok || served {
			t.Fatalf("%s with a landing thread free: ok %v served %v, want pinned", link, ok, served)
		}
		_ = unix.Close(pin)
	}
	withMaxStalledLandings(t, 0)
	for _, link := range links {
		pin, ok, served := pinKernelServed(os.Getpid(), link)
		if ok && !served {
			_ = unix.Close(pin)
			t.Fatalf("%s with no landing thread free was landed on by the calling thread", link)
		}
		if !ok || !served {
			t.Fatalf("%s with no landing thread free: ok %v served %v, want served (a counted gap)", link, ok, served)
		}
	}
}

// A sibling can dup2 a FUSE descriptor onto the number between the guard's
// fdinfo check and its landing. The guard never waits on that mount (with
// auditing on the landing asks its server, which may be a stopped tracee)
// and never pins it: the swapped link is answered served (#24684).
func TestADup2AfterTheFdinfoCheckIsNeverPinnedOrWaitedFor(t *testing.T) {
	mnt := filepath.Join(fuseFixture(t), "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp(filepath.Dir(mnt), "kernel")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	num, err := unix.Open(f.Name(), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(num) }()
	m := mountFuse(t, mnt)
	fuseRoot := m.landOn(t)
	defer func() { _ = unix.Close(fuseRoot) }()
	var swapped atomic.Bool
	var swapErr error
	watchLandings(t)
	landingHook = func(string) {
		if !swapped.Swap(true) {
			swapErr = unix.Dup3(fuseRoot, num, unix.O_CLOEXEC)
		}
	}
	link := fmt.Sprintf("/proc/self/fd/%d", num)
	var pin int
	var ok, served bool
	m.decides(t, "the guard of "+link, func() bool {
		pin, ok, served = pinKernelServed(os.Getpid(), link)
		return true
	})
	if !swapped.Load() || swapErr != nil {
		t.Fatalf("the swap did not happen (ran %v: %v)", swapped.Load(), swapErr)
	}
	if ok && !served {
		_ = unix.Close(pin)
		t.Fatalf("%s, swapped to a FUSE mount after its check, was pinned", link)
	}
	if !ok || !served {
		t.Fatalf("%s swapped to a FUSE mount: ok %v served %v, want served", link, ok, served)
	}
}
