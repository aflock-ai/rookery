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

package fanotify

import (
	"context"
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/internal/hosttracing"
)

// Which files the build's credentials may write, by mode bits alone. A build
// running as root keeps hash-once on root-owned files (system headers) and
// loses it only on world-writable ones; before SetBuildCredential nothing is
// writable.
func TestBuildMayWrite(t *testing.T) {
	st := func(uid, gid, mode uint32) *syscall.Stat_t {
		return &syscall.Stat_t{Uid: uid, Gid: gid, Mode: syscall.S_IFREG | mode}
	}
	var unset Handler
	if unset.buildMayWrite(st(1000, 1000, 0o644)) {
		t.Error("a file was writable by a build whose credentials were never given")
	}
	user := &Handler{}
	user.SetBuildCredential(1000, 1000)
	root := &Handler{}
	root.SetBuildCredential(0, 0)
	for _, c := range []struct {
		name       string
		h          *Handler
		st         *syscall.Stat_t
		want       bool
		whyNotSafe string
	}{
		{"own cache file", user, st(1000, 1000, 0o644), true, ""},
		{"own read-only module source", user, st(1000, 1000, 0o444), false, "go's module cache is 0444"},
		{"group-writable, the build's group", user, st(0, 1000, 0o664), true, ""},
		{"group-writable, another group", user, st(0, 50, 0o664), false, "supplementary groups are not read"},
		{"another user's file", user, st(1001, 1001, 0o644), false, ""},
		{"root's header", user, st(0, 0, 0o644), false, ""},
		{"world-writable", user, st(0, 0, 0o666), true, ""},
		{"root build, root's header", root, st(0, 0, 0o644), false, "hash-once on system headers"},
		{"root build, world-writable", root, st(0, 0, 0o666), true, ""},
		{"no stat", user, nil, false, ""},
	} {
		if got := c.h.buildMayWrite(c.st); got != c.want {
			t.Errorf("%s: buildMayWrite = %v, want %v %s", c.name, got, c.want, c.whyNotSafe)
		}
	}
}

// markTestHandler starts a hash-once handler over dir, as if dir were
// outside the workspace and every scratch root, with the build running as
// uid:gid; stop drains it. stop also runs at cleanup, once, so a Fatalf
// before the caller's stop() still drains the handler.
func markTestHandler(t *testing.T, dir string, uid, gid uint32) (h *Handler, stop func()) {
	t.Helper()
	t.Setenv(EnvVarIgnoreOnce, "1")
	h, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	asIfOutsideTheWorkspace(t, h, dir)
	h.SetBuildCredential(uid, gid)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = h.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			_ = h.Close()
			wg.Wait()
		})
	}
	t.Cleanup(stop)
	return h, stop
}

func markTestDir(t *testing.T) string {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("requires root for fanotify")
	}
	hosttracing.SkipUnlessIsolated(t) // New marks whole filesystems (#11877)
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755)
	skipIfNoFanotify(t, dir)
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	return dir
}

// A cache file of the build's own (its uid, writable), outside the workspace
// and every scratch root: no hash-once mark, so each open is delivered and
// hashed, and the build's rewrite of it in place is no window: the reread
// after it is delivered and its material is the new bytes.
func TestABuildWritableFileKeepsNoMarkAndItsRewriteIsNoWindow(t *testing.T) {
	dir := markTestDir(t)
	target := dir + "/index.rkyv"
	before, after := []byte("the cache before"), []byte("THE CACHE AFTER!")
	if err := os.WriteFile(target, before, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(target, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	h, stop := markTestHandler(t, dir, 65534, 65534)
	pgid := buildGroup(t, h)
	if _, delta := catTwice(t, h, target, pgid); delta == 0 {
		t.Fatalf("a file the build may write was ignore-marked (its repeat open was not hashed)")
	}
	store := exec.Command(os.Args[0], "-test.run=^TestHelperMmapStore$")
	store.Env = append(os.Environ(), mmapStoreTarget+"="+target, mmapStoreBytes+"="+string(after), rereadEnv+"=1")
	store.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: pgid}
	if out, err := combinedOutputArmed(store); err != nil {
		t.Fatalf("rewrite: %v\n%s", err, out)
	}
	stop()
	s := h.GetStats()
	// Other files (cat, the loader, libc) are marked as before; only the
	// window on target is asserted.
	if s.UnobservedRewriteWindows != 0 {
		t.Fatalf("windows %d: the rewrite of a build-writable file was counted", s.UnobservedRewriteWindows)
	}
	if got, held := h.Digests()[target]; !held || got != sha256.Sum256(after) {
		t.Fatalf("the reread after the rewrite is not the new bytes' material (held=%v)", held)
	}
}

// The attacker: a file the build reads but may not write (root's, 0644; the
// build runs as nobody) keeps hash-once, and a process OUTSIDE the build
// rewrites it through a shared mapping and rereads it at once. That window
// may hide a read, so it must stay counted.
func TestAnOutsiderRewritingAMarkedFileTheBuildReadStaysAWindow(t *testing.T) {
	dir := markTestDir(t)
	target := dir + "/header.h"
	before, after := []byte("the bytes before"), []byte("THE BYTES AFTER!")
	if err := os.WriteFile(target, before, 0o644); err != nil {
		t.Fatal(err)
	}
	h, stop := markTestHandler(t, dir, 65534, 65534)
	pgid := buildGroup(t, h)
	if _, delta := catTwice(t, h, target, pgid); delta != 0 {
		t.Fatalf("a file the build may not write was not ignore-marked (repeat cat hashed %d)", delta)
	}
	// Not in the build's group: an outsider.
	store := exec.Command(os.Args[0], "-test.run=^TestHelperMmapStore$")
	store.Env = append(os.Environ(), mmapStoreTarget+"="+target, mmapStoreBytes+"="+string(after), rereadEnv+"=1")
	if out, err := combinedOutputArmed(store); err != nil {
		t.Fatalf("rewrite: %v\n%s", err, out)
	}
	stop()
	if s := h.GetStats(); s.UnobservedRewriteWindows == 0 {
		t.Fatalf("an outsider's rewrite of a marked file the build read was not counted; stats=%+v", s)
	}
}
