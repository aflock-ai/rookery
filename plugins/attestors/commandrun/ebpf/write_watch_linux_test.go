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
	"runtime"
	"strings"
	"testing"
)

// The write watch vouches for a count only when every hook a write after the
// hash must pass attached and ran every time it was hit (#24600).
func TestWriteWatchHealthNeedsEveryHookAttachedAndUnmissed(t *testing.T) {
	all := func() (map[string]bool, map[string]uint64) {
		a, m := map[string]bool{}, map[string]uint64{}
		for _, r := range WriteWatchHooks() {
			a[r], m[r] = true, 0
		}
		return a, m
	}
	a, m := all()
	if ok, why := writeWatchHealth(a, m, true); !ok {
		t.Fatalf("every hook attached and unmissed: not sound (%s)", why)
	}
	if ok, why := writeWatchHealth(a, m, false); ok || !strings.Contains(why, "recursion_misses") {
		t.Fatalf("misses unmeasured: sound %v (%s)", ok, why)
	}
	for _, r := range WriteWatchHooks() {
		a, m := all()
		delete(a, r)
		if ok, why := writeWatchHealth(a, m, true); ok || !strings.Contains(why, r) {
			t.Errorf("%s not attached: sound %v (%s)", r, ok, why)
		}
		a, m = all()
		m[r] = 1
		if ok, why := writeWatchHealth(a, m, true); ok || !strings.Contains(why, r) {
			t.Errorf("%s missed a run: sound %v (%s)", r, ok, why)
		}
		a, m = all()
		delete(m, r)
		if ok, why := writeWatchHealth(a, m, true); ok || !strings.Contains(why, r) {
			t.Errorf("%s misses unread: sound %v (%s)", r, ok, why)
		}
	}
}

// A consumer whose hooks did not all attach arms nothing (today's rule), and
// one that is closed refuses an arm (the read is then not credited) and
// answers counts only from the snapshot it took while the hooks were attached.
func TestWriteWatchArmAndCountAfterClose(t *testing.T) {
	var c Consumer
	if _, armed, err := c.ArmWriteWatch(1, 2); armed || err != nil {
		t.Fatalf("no hooks: armed %v, err %v; want off", armed, err)
	}
	if _, ok := c.WriteWatchCount(1, 2); ok {
		t.Fatal("no hooks: a count answered")
	}
	c.watchCapable = true
	c.watchDone = true
	if _, armed, err := c.ArmWriteWatch(1, 2); armed || err == nil {
		t.Fatalf("closed: armed %v, err %v; want an error", armed, err)
	}
	k := watchKey{Ino: 2, Dev: kernelDev(1)}
	c.watchSnap = map[watchKey]uint64{k: 3}
	if _, ok := c.WriteWatchCount(1, 2); ok {
		t.Fatal("unsound snapshot answered a count")
	}
	c.watchSound = true
	if n, ok := c.WriteWatchCount(1, 2); !ok || n != 3 {
		t.Fatalf("count = %d, %v; want 3, true", n, ok)
	}
	if _, ok := c.WriteWatchCount(1, 9); ok {
		t.Fatal("a file never armed answered a count")
	}
}

// CloseAsync hands the probes' detach to the background, but the counts must
// be read before it returns: the caller harvests the fanotify digests next,
// and a harvest that ran before the background snapshot found no count and
// credited no watched read (unverified), at random. With one P the background
// goroutine does not run before the check below, so a snapshot taken there is
// missed every time.
func TestCloseAsyncSnapshotsTheWatchBeforeItReturns(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	c := &Consumer{watchCapable: true}
	released := make(chan struct{})
	c.CloseAsync(func() { close(released) })
	c.watchMu.RLock()
	done := c.watchDone
	c.watchMu.RUnlock()
	<-released
	if !done {
		t.Fatal("CloseAsync returned before the write watch was snapshotted; a harvest now finds no count")
	}
}
