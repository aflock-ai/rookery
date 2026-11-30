// jade:ring local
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

//go:build linux

package fanotify

import (
	"context"
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The session starter used to sleep a fixed 50 ms after launching Run, to let
// it reach its first poll before the build forked. Every traced step paid it.
// Run now says when it is about to poll, and the starter waits for that.

func TestHandler_StartedClosesOnceRunIsAboutToPoll(t *testing.T) {
	h, _ := newTmpfsHandler(t, nil)
	defer func() { _ = h.Close() }()
	select {
	case <-h.Started():
		t.Fatal("Started was closed before Run began")
	default:
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = h.Run(ctx); close(done) }()
	select {
	case <-h.Started():
	case <-time.After(5 * time.Second):
		t.Fatal("Started never closed")
	}
	cancel()
	<-done
}

// A Run that returns without ever polling (the handler was closed first) must
// still release a starter waiting on Started, or the build would never start.
func TestHandler_StartedClosesWhenRunReturnsEarly(t *testing.T) {
	h, _ := newTmpfsHandler(t, nil)
	_ = h.Close()
	done := make(chan struct{})
	go func() { _ = h.Run(context.Background()); close(done) }()
	select {
	case <-h.Started():
	case <-time.After(5 * time.Second):
		t.Fatal("Started never closed for a Run that returned at once")
	}
	<-done
}

// A handler built without New (tests do) must not hang a caller of Started.
func TestHandler_StartedOnAZeroHandlerDoesNotPanic(t *testing.T) {
	h := &Handler{}
	if h.Started() == nil {
		t.Fatal("Started returned a nil channel, which blocks forever")
	}
}

// The sleep was added (00b6de8df2) because the first ~100 ms of a build's
// opens raced a handler that had not reached its poll. A build forked the
// instant Started closes must have its first open hashed all the same.
func TestHandler_AnOpenRightAfterStartedIsHashed(t *testing.T) {
	var file string
	h, mnt := newTmpfsHandler(t, func(mnt string) {
		file = filepath.Join(mnt, "first.txt")
		if err := os.WriteFile(file, []byte("the first open of the build\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	defer func() { _ = h.Close() }()
	_ = mnt
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = h.Run(ctx); close(done) }()
	<-h.Started()
	cat := exec.Command("cat", file)
	if err := runArmed(asBuild(cat)); err != nil { // armed: the guarded start (#15542)
		t.Fatalf("cat: %v", err)
	}
	cancel()
	<-done
	_ = h.Close() // harvest after Close, as the attestor does (#18315, #24624)
	want := sha256.Sum256([]byte("the first open of the build\n"))
	got, ok := h.Digests()[file]
	if !ok || got != want {
		t.Fatalf("digest of the first open = %x (recorded: %v), want %x", got, ok, want)
	}
}
