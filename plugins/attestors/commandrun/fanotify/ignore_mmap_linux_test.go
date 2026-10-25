// jade:ring merge-queue
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/internal/hosttracing"
	"golang.org/x/sys/unix"
)

// A store through a shared mapping raises no FS_MODIFY, so the kernel keeps
// the ignore mark (either flag) through it. The writer's close raises
// FAN_CLOSE_WRITE; the handler must then remove the mark, or the build's next
// open of the file is never delivered and the file it read is missing from
// the materials (#15568). The material must be the new bytes' digest.
func TestIgnoreOnce_ReadAfterAnMmapRewriteIsHashed(t *testing.T) {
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

	target := dir + "/material.bin"
	before := []byte("bytes before the mmap store")
	after := []byte("BYTES AFTER  THE MMAP STORE")
	if err := os.WriteFile(target, before, 0o644); err != nil {
		t.Fatal(err)
	}
	chownToSudoInvoker(dir)

	t.Setenv(EnvVarIgnoreOnce, "1")
	h, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	asIfOutsideTheWorkspace(t, h, dir)
	defer h.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = h.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)

	pgid := buildGroup(t, h)
	if _, delta := catTwice(t, h, target, pgid); delta != 0 {
		t.Skipf("ignore mark did not take (repeat cat hashed %d); nothing to measure", delta)
	}

	// The store is made by a build process: the handler never acts on its
	// own pid's events, this test's included.
	store := exec.Command(os.Args[0], "-test.run=^TestHelperMmapStore$")
	store.Env = append(os.Environ(), mmapStoreTarget+"="+target, mmapStoreBytes+"="+string(after))
	store.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: pgid}
	if out, err := combinedOutputArmed(store); err != nil {
		t.Fatalf("mmap store: %v\n%s", err, out)
	}
	time.Sleep(150 * time.Millisecond)
	if b, _ := os.ReadFile(target); string(b) != string(after) {
		t.Fatalf("the helper did not store the new bytes: %q", b)
	}

	hashed := h.GetStats().EventsHashed
	cmd := exec.Command("/bin/cat", target)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: pgid}
	if err := runArmed(cmd); err != nil {
		t.Fatalf("cat: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	reread := h.GetStats().EventsHashed - hashed

	cancel()
	_ = h.Close()
	wg.Wait()

	if reread == 0 {
		t.Errorf("the open after the mmap rewrite was not delivered: the ignore mark outlived the writer's close; stats=%+v", h.GetStats())
	}
	got, held := h.Digests()[target]
	switch {
	case held && got == sha256.Sum256(before):
		t.Fatalf("the material is the digest of the bytes before the mmap store: a stale attestation")
	case !held || got != sha256.Sum256(after):
		t.Fatalf("the file the build read after the rewrite is missing from the materials (held=%v)", held)
	}
	if s := h.GetStats(); s.IgnoreMarksRemoved == 0 {
		t.Errorf("IgnoreMarksRemoved = 0 after a rewrite of an ignored file; stats=%+v", s)
	}
}

const (
	mmapStoreTarget = "FANOTIFY_TEST_MMAP_STORE_TARGET"
	mmapStoreBytes  = "FANOTIFY_TEST_MMAP_STORE_BYTES"
)

// TestHelperMmapStore is TestIgnoreOnce_ReadAfterAnMmapRewriteIsHashed's
// child: it overwrites the target through a shared mapping. Run directly, it
// does nothing.
func TestHelperMmapStore(t *testing.T) {
	target := os.Getenv(mmapStoreTarget)
	if target == "" {
		return
	}
	b := []byte(os.Getenv(mmapStoreBytes))
	f, err := os.OpenFile(target, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	m, err := unix.Mmap(int(f.Fd()), 0, len(b), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	copy(m, b)
	if err := unix.Msync(m, unix.MS_SYNC); err != nil {
		t.Fatal(err)
	}
	if err := unix.Munmap(m); err != nil {
		t.Fatal(err)
	}
	rereadIfAsked(t, f, target)
}

const (
	rewriteModeEnv = "FANOTIFY_TEST_REWRITE_MODE"
	rereadEnv      = "FANOTIFY_TEST_REREAD"
)

// TestHelperWriteStore is the write(2) twin of TestHelperMmapStore.
func TestHelperWriteStore(t *testing.T) {
	target := os.Getenv(mmapStoreTarget)
	if target == "" || os.Getenv(rewriteModeEnv) != "write" {
		return
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(os.Getenv(mmapStoreBytes)); err != nil {
		t.Fatal(err)
	}
	rereadIfAsked(t, f, target)
}

// rereadIfAsked closes the writer's descriptor and, when asked, opens and
// reads the file again at once: the close-write is still queued for the
// handler when the reread's open happens.
func rereadIfAsked(t *testing.T, f *os.File, target string) {
	t.Helper()
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if os.Getenv(rereadEnv) != "" {
		if _, err := os.ReadFile(target); err != nil {
			t.Fatal(err)
		}
	}
}

// A build that rewrites a file it read (hashed and ignore-marked) and reads
// it again immediately: the close-write is asynchronous, so the reread's
// open can come before the handler has removed the mark. The reread must
// be delivered and its bytes be the material, through write(2) and through
// a shared mapping alike (review of #15574).
func TestIgnoreOnce_ImmediateRereadAfterARewriteIsAMaterial(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root for fanotify")
	}
	hosttracing.SkipUnlessIsolated(t) // New marks whole filesystems (#11877)
	for _, mode := range []string{"write", "mmap"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			_ = os.Chmod(dir, 0o755)
			skipIfNoFanotify(t, dir)
			if real, err := filepath.EvalSymlinks(dir); err == nil {
				dir = real
			}
			target := dir + "/material.bin"
			before, after := []byte("the bytes before"), []byte("THE BYTES AFTER!")
			if err := os.WriteFile(target, before, 0o644); err != nil {
				t.Fatal(err)
			}
			chownToSudoInvoker(dir)
			t.Setenv(EnvVarIgnoreOnce, "1")
			h, err := New(dir)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer h.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var wg sync.WaitGroup
			wg.Add(1)
			go func() { defer wg.Done(); _ = h.Run(ctx) }()
			time.Sleep(50 * time.Millisecond)

			pgid := buildGroup(t, h)
			first, _ := catTwice(t, h, target, pgid)
			if first == 0 {
				t.Fatal("the first read was not hashed")
			}
			helper := "^TestHelperWriteStore$"
			if mode == "mmap" {
				helper = "^TestHelperMmapStore$"
			}
			store := exec.Command(os.Args[0], "-test.run="+helper)
			store.Env = append(os.Environ(), mmapStoreTarget+"="+target, mmapStoreBytes+"="+string(after),
				rewriteModeEnv+"="+mode, rereadEnv+"=1")
			store.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: pgid}
			if out, err := combinedOutputArmed(store); err != nil {
				t.Fatalf("rewrite: %v\n%s", err, out)
			}
			cancel()
			_ = h.Close()
			wg.Wait()
			got, held := h.Digests()[target]
			if !held || got != sha256.Sum256(after) {
				t.Fatalf("the immediate reread after a %s rewrite is not the material (held=%v, before=%v); stats=%+v",
					mode, held, held && got == sha256.Sum256(before), h.GetStats())
			}
		})
	}
}

// Once a file the handler had ignore-marked is written, every later open of
// it is delivered: a second rewrite through a mapping would otherwise be
// read unseen again (#15568).
func TestIgnoreOnce_AWrittenFileIsNeverIgnoredAgain(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root for fanotify")
	}
	hosttracing.SkipUnlessIsolated(t) // New marks whole filesystems (#11877)
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755)
	skipIfNoFanotify(t, dir)
	target := dir + "/material.bin"
	if err := os.WriteFile(target, []byte("FIRST!"), 0o644); err != nil {
		t.Fatal(err)
	}
	chownToSudoInvoker(dir)
	t.Setenv(EnvVarIgnoreOnce, "1")
	h, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	asIfOutsideTheWorkspace(t, h, dir)
	defer h.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = h.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)

	pgid := buildGroup(t, h)
	if _, delta := catTwice(t, h, target, pgid); delta != 0 {
		t.Skipf("ignore mark did not take (repeat cat hashed %d); nothing to measure", delta)
	}
	// The rewrite is a build process's store through a shared mapping (the
	// handler never acts on its own pid's events, this test's included).
	store := exec.Command(os.Args[0], "-test.run=^TestHelperMmapStore$")
	store.Env = append(os.Environ(), mmapStoreTarget+"="+target, mmapStoreBytes+"=SECOND")
	store.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: pgid}
	if out, err := combinedOutputArmed(store); err != nil {
		t.Fatalf("mmap store: %v\n%s", err, out)
	}
	time.Sleep(150 * time.Millisecond)
	if _, delta := catTwice(t, h, target, pgid); delta == 0 {
		t.Errorf("after the file was written, a repeat open was not delivered: it was ignore-marked again; stats=%+v", h.GetStats())
	}
	if s := h.GetStats(); s.UnobservedRewriteWindows != 1 {
		t.Errorf("UnobservedRewriteWindows = %d, want 1 (one close-write found a live mark); stats=%+v", s.UnobservedRewriteWindows, s)
	}
	cancel()
	_ = h.Close()
	wg.Wait()
}

// Outside the workspace and scratch roots a file keeps hash-once, so a
// mapped rewrite plus an immediate reread can still be lost there. It must
// then be reported: the close-write that found the live mark is counted,
// and that count is a coverage gap (review of #15574).
func TestIgnoreOnce_ARewriteOutsideTheWorkspaceIsReported(t *testing.T) {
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
	target := dir + "/header.h"
	before, after := []byte("the bytes before"), []byte("THE BYTES AFTER!")
	if err := os.WriteFile(target, before, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvVarIgnoreOnce, "1")
	h, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer h.Close()
	asIfOutsideTheWorkspace(t, h, dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = h.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)

	pgid := buildGroup(t, h)
	if _, delta := catTwice(t, h, target, pgid); delta != 0 {
		t.Fatalf("a file outside the workspace was not ignore-marked (repeat cat hashed %d)", delta)
	}
	store := exec.Command(os.Args[0], "-test.run=^TestHelperMmapStore$")
	store.Env = append(os.Environ(), mmapStoreTarget+"="+target, mmapStoreBytes+"="+string(after), rereadEnv+"=1")
	store.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: pgid}
	if out, err := combinedOutputArmed(store); err != nil {
		t.Fatalf("rewrite: %v\n%s", err, out)
	}
	cancel()
	_ = h.Close()
	wg.Wait()
	got, held := h.Digests()[target]
	s := h.GetStats()
	if held && got == sha256.Sum256(after) {
		t.Logf("the reread was delivered this time; windows counted %d", s.UnobservedRewriteWindows)
	}
	if s.UnobservedRewriteWindows == 0 {
		t.Fatalf("a rewrite of an ignore-marked file was not counted (material held=%v); stats=%+v", held, s)
	}
}

// A build-cache file keeps its hash-once mark, and its rewrite is no
// window while it is cache. Renamed from the cache into the workspace it is
// a material like any other, so a mapped rewrite plus an immediate reread
// there, which hash-once can lose, must be reported (review of #15574).
func TestIgnoreOnce_ARewriteOfAFileRenamedOutOfTheCacheIsReported(t *testing.T) {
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
	cache, ws := dir+"/cache", dir+"/ws"
	for _, d := range []string{cache, ws} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cached, target := cache+"/obj", ws+"/obj"
	before, after := []byte("the bytes before"), []byte("THE BYTES AFTER!")
	if err := os.WriteFile(cached, before, 0o644); err != nil {
		t.Fatal(err)
	}
	chownToSudoInvoker(dir)
	t.Setenv(EnvVarIgnoreOnce, "1")
	h, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer h.Close()
	asIfOutsideTheWorkspace(t, h, dir)
	h.SkipHash = func(p string) bool { return strings.HasPrefix(p, cache+"/") }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = h.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)

	pgid := buildGroup(t, h)
	catTwice(t, h, cached, pgid)
	h.ignoreMu.Lock()
	m, held := h.ignoredInodes[statKey(t, cached)]
	h.ignoreMu.Unlock()
	if !held || !m.cache {
		t.Skipf("the cache file was not ignore-marked as cache (held=%v); nothing to measure", held)
	}
	if err := os.Rename(cached, target); err != nil {
		t.Fatal(err)
	}
	store := exec.Command(os.Args[0], "-test.run=^TestHelperMmapStore$")
	store.Env = append(os.Environ(), mmapStoreTarget+"="+target, mmapStoreBytes+"="+string(after), rereadEnv+"=1")
	store.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: pgid}
	if out, err := combinedOutputArmed(store); err != nil {
		t.Fatalf("rewrite: %v\n%s", err, out)
	}
	cancel()
	_ = h.Close()
	wg.Wait()
	got, delivered := h.Digests()[target]
	s := h.GetStats()
	if delivered && got == sha256.Sum256(after) {
		t.Logf("the reread was delivered this time; windows counted %d", s.UnobservedRewriteWindows)
	}
	if s.UnobservedRewriteWindows == 0 {
		t.Fatalf("a rewrite of a file renamed out of the cache was not counted (material held=%v); stats=%+v", delivered, s)
	}
}

// combinedOutputArmed is cmd.CombinedOutput with the start done by
// startArmed (#15542).
func combinedOutputArmed(cmd *exec.Cmd) ([]byte, error) {
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := runArmed(cmd)
	return out.Bytes(), err
}
