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

package commandrun

import (
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

func TestShouldCaptureFD(t *testing.T) {
	held := fakeFanotify{"/usr/include/stdio.h": true}
	rd := func(path string, fd int32, flags uint32) *ebpf.OpenatEvent {
		return &ebpf.OpenatEvent{Path: path, FD: fd, Flags: flags}
	}
	cases := []struct {
		name         string
		ev           *ebpf.OpenatEvent
		fan          fanotifyDigestHolder
		hashDisabled bool
		noFd         bool
		want         bool
	}{
		{"read, no fanotify session", rd("/usr/include/stdio.h", 3, 0), nil, false, false, true},
		{"read, session, path not held", rd("/tmp/cc1.s", 3, 0), held, true, false, true},
		{"read, session, path held", rd("/usr/include/stdio.h", 3, 0), held, true, false, false},
		{"read, held, but the pool's hash is not disabled", rd("/usr/include/stdio.h", 3, 0), held, false, false, true},
		{"failed open", rd("/tmp/x", -2, 0), nil, false, false, false},
		{"write only", rd("/tmp/x", 3, syscall.O_WRONLY), nil, false, false, false},
		{"O_PATH", rd("/tmp/x", 3, 0x200000), nil, false, false, false},
		{"dev no-fd mode", rd("/tmp/x", 3, 0), nil, false, true, false},
		{"read-write, held", rd("/usr/include/stdio.h", 3, syscall.O_RDWR), held, true, false, false},
		{"read-write, not held", rd("/tmp/y", 3, syscall.O_RDWR), held, true, false, true},
	}
	for _, c := range cases {
		if got := shouldCaptureFD(c.ev, c.fan, c.hashDisabled, c.noFd); got != c.want {
			t.Errorf("%s: shouldCaptureFD = %v, want %v", c.name, got, c.want)
		}
	}
}

type pipelineRun struct {
	grabs, deferred uint64
	unhashed        []string
}

// runOpenPipeline drives n opens of path through the real capture and hash
// stages (startOpenPipeline, openCapturer.capture, recordHeldOpen). The
// fanotify holder decides whether capture is skipped; the hasher side always
// treats the path as held, as it does when fanotify holds it, so the two runs
// differ only in whether the descriptor was pinned first.
func runOpenPipeline(t *testing.T, path string, n int, fan fanotifyDigestHolder) pipelineRun {
	t.Helper()
	real := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(real, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var grabs, attempts, ok, lost, deferred atomic.Uint64
	c := &openCapturer{
		fan: fan, hashDisabled: true,
		grab: func(uint32, int32) (*os.File, error) {
			grabs.Add(1)
			return os.Open(real)
		},
		attempts: &attempts, succeeded: &ok, identityLost: &lost,
	}
	pctx := newDigestTestContext(t)
	in := make(chan *pendingHash, n)
	for i := 0; i < n; i++ {
		in <- &pendingHash{ev: &ebpf.OpenatEvent{PID: 100, TGID: 100, PPID: 1, Path: path, FD: 3}}
	}
	close(in)
	stop := make(chan struct{})
	finish := startOpenPipeline(in, stop, 4, 2, 8, c.capture,
		func(ph *pendingHash) {
			if ph.file != nil {
				_ = ph.file.Close()
			}
		},
		func(ph *pendingHash) { recordHeldOpen(pctx, ph, &deferred) })
	finish()
	run := pipelineRun{grabs: grabs.Load(), deferred: deferred.Load()}
	for _, p := range pctx.procInfoArray() {
		for _, u := range p.UnhashedOpens {
			run.unhashed = append(run.unhashed, u.Path+"|"+u.Reason)
		}
	}
	return run
}

// N opens of one path fanotify holds cost no descriptor capture, are all
// counted as deferred, and leave the same UnhashedOpens the eager capture left.
func TestOpenPipelineSkipsCaptureForAHeldPath(t *testing.T) {
	const n = 200
	const path = "/usr/include/stdio.h"
	before := runOpenPipeline(t, path, n, nil) // no holder: every open is captured
	after := runOpenPipeline(t, path, n, fakeFanotify{path: true})
	if before.grabs != n {
		t.Fatalf("baseline captured %d of %d opens", before.grabs, n)
	}
	if after.grabs != 0 {
		t.Errorf("a held path was captured %d times, want 0", after.grabs)
	}
	if after.deferred != n || before.deferred != n {
		t.Errorf("deferred records: before %d after %d, want %d both", before.deferred, after.deferred, n)
	}
	if len(after.unhashed) == 0 || !reflect.DeepEqual(before.unhashed, after.unhashed) {
		t.Errorf("UnhashedOpens changed: before %v after %v", before.unhashed, after.unhashed)
	}
}

// A path fanotify does not hold is still captured: the skip is only for held paths.
func TestOpenPipelineStillCapturesAnUnheldPath(t *testing.T) {
	r := runOpenPipeline(t, "/tmp/cc1.s", 10, fakeFanotify{"/usr/include/stdio.h": true})
	if r.grabs != 10 {
		t.Errorf("an unheld path was captured %d of 10 times", r.grabs)
	}
}
