// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"context"
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/internal/hosttracing"
)

// buildGroup starts a long-lived process-group leader and scopes the
// handler to that group, the way a real run scopes it to the wrapped build.
// The marks cover the whole filesystem holding the workspace, so without
// the scope every other process opening a fresh file there (a parallel test
// binary, the Go build cache) lands in EventsHashed and the measurement
// stops being about the cat runs.
func buildGroup(t *testing.T, h *Handler) int {
	t.Helper()
	skipWithoutPidfd(t)
	leader := exec.Command("/bin/sleep", "600")
	leader.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := startArmed(leader); err != nil {
		t.Fatalf("start group leader: %v", err)
	}
	t.Cleanup(func() {
		_ = leader.Process.Kill()
		_ = leader.Wait()
	})
	h.SetBuildPgid(leader.Process.Pid)
	return leader.Process.Pid
}

// catTwice runs `/bin/cat target` once inside process group pgid,
// snapshots EventsHashed, runs it again, and returns (hashedAfterFirst,
// deltaOnSecond). Each cat opens the target plus its own shared libs; both
// runs touch the same set.
func catTwice(t *testing.T, h *Handler, target string, pgid int) (uint64, uint64) {
	t.Helper()
	run := func() {
		cmd := exec.Command("/bin/cat", target)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: pgid}
		if sudoUid := os.Getenv("SUDO_UID"); sudoUid != "" {
			uid, _ := strconv.Atoi(sudoUid)
			gid, _ := strconv.Atoi(os.Getenv("SUDO_GID"))
			cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), NoSetGroups: true}
		}
		if err := runArmed(cmd); err != nil {
			t.Fatalf("cat %s: %v", target, err)
		}
		time.Sleep(150 * time.Millisecond) // let the handler drain
	}
	run()
	first := h.GetStats().EventsHashed
	run()
	second := h.GetStats().EventsHashed
	return first, second - first
}

// TestIgnoreOnce_SuppressesRepeatOpenPerm is the LOAD-BEARING experiment:
// it proves on the running kernel that adding an inode FAN_MARK_IGNORE for
// FAN_OPEN_PERM actually stops the kernel re-delivering open-permission
// events for that inode. The whole "hash each inode once" design rests on
// this — both agents flagged it as unverified. If this passes, the storm
// of repeat opens on a cold build collapses in-kernel.
//
// Signal: with ignoreOnce ON, a SECOND identical `cat` adds ZERO new hash
// events (everything it touches was hashed + ignored on the first run).
func TestIgnoreOnce_SuppressesRepeatOpenPerm(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root for fanotify")
	}
	hosttracing.SkipUnlessIsolated(t) // New marks whole filesystems (#11877)
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755)
	skipIfNoFanotify(t, dir)

	target := dir + "/material.bin"
	if err := os.WriteFile(target, []byte("once-only content"), 0o644); err != nil {
		t.Fatal(err)
	}
	chownToSudoInvoker(dir)

	// The off switch this variable once was is read by nothing: New hashes
	// each inode once whatever the environment says.
	t.Setenv("CILOCK_FANO_IGNORE_ONCE", "off")
	h, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	asIfOutsideTheWorkspace(t, h, dir)
	defer h.Close()
	if !h.ignoreOnce {
		t.Fatal("New left ignoreOnce off")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = h.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)

	first, delta := catTwice(t, h, target, buildGroup(t, h))

	stats := h.GetStats()
	if first == 0 {
		t.Fatalf("first run hashed nothing; handler not active? stats=%+v", stats)
	}
	if stats.IgnoreMarksAdded == 0 {
		t.Fatalf("no ignore marks were added; experiment inactive; stats=%+v", stats)
	}
	if delta != 0 {
		t.Errorf("FAN_MARK_IGNORE did NOT suppress repeat opens: second run hashed %d new events (want 0); stats=%+v", delta, stats)
	}

	cancel()
	_ = h.Close()
	wg.Wait()
}

// TestIgnoreOnce_DisabledStillRehashes is the control: WITHOUT the
// experiment, the kernel re-delivers FAN_OPEN_PERM on every open, so a
// second cat re-hashes. Confirms the delta==0 above is caused by the
// ignore mark, not by some other dedup masking the measurement.
func TestIgnoreOnce_DisabledStillRehashes(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root for fanotify")
	}
	hosttracing.SkipUnlessIsolated(t) // New marks whole filesystems (#11877)
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755)
	skipIfNoFanotify(t, dir)

	target := dir + "/material.bin"
	if err := os.WriteFile(target, []byte("rehash me"), 0o644); err != nil {
		t.Fatal(err)
	}
	chownToSudoInvoker(dir)

	h, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// New always turns ignoreOnce on, so the control turns it off before Run.
	h.ignoreOnce = false
	defer h.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = h.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)

	_, delta := catTwice(t, h, target, buildGroup(t, h))
	if delta == 0 {
		t.Errorf("control failed: second run hashed 0 new events without ignore-once — the measurement is masked by another dedup, so the suppression test is not meaningful")
	}

	cancel()
	_ = h.Close()
	wg.Wait()
}

// TestIgnoreOnce_ModifyReArmsTheMaterial is the correctness half of the
// experiment: the ignore mark is added without survive-modify, so a write
// clears it and the next open is hashed again. Without that a material
// rewritten mid-build would keep the digest of its old bytes. It runs on
// whichever ignore flag the kernel takes (FAN_MARK_IGNORE on 6.0+,
// FAN_MARK_IGNORED_MASK before, #15560), so the kernel matrix proves the
// re-arm on each line.
func TestIgnoreOnce_ModifyReArmsTheMaterial(t *testing.T) {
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
	if err := os.WriteFile(target, []byte("before the rewrite"), 0o644); err != nil {
		t.Fatal(err)
	}
	chownToSudoInvoker(dir)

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
		t.Fatalf("ignore mark did not take: the repeat cat hashed %d events; stats=%+v", delta, h.GetStats())
	}

	after := []byte("after the rewrite")
	if err := os.WriteFile(target, after, 0o644); err != nil {
		t.Fatal(err)
	}
	before := h.GetStats().EventsHashed
	cmd := exec.Command("/bin/cat", target)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: pgid}
	if err := runArmed(cmd); err != nil {
		t.Fatalf("cat %s: %v", target, err)
	}
	time.Sleep(150 * time.Millisecond) // let the handler drain

	stats := h.GetStats()
	if stats.EventsHashed == before {
		t.Fatalf("the open after a write was not re-delivered: the ignore mark survived the modify; stats=%+v", stats)
	}
	h.digestMu.Lock()
	got, ok := h.digests[target]
	h.digestMu.Unlock()
	if want := sha256.Sum256(after); !ok || got != want {
		t.Fatalf("digest of %s after the rewrite = %x (held %v), want the new bytes' %x", target, got, ok, want)
	}

	cancel()
	_ = h.Close()
	wg.Wait()
}

// asIfOutsideTheWorkspace makes h treat the files the test made in dir as
// ones the build does not rewrite, which is when hash-once marks them
// (buildMayRewrite): the workspace becomes dir/ws and there are no scratch
// roots, so dir's files are outside both.
func asIfOutsideTheWorkspace(t *testing.T, h *Handler, dir string) {
	t.Helper()
	h.workspaceRoot = filepath.Join(dir, "ws")
	h.tempRoots = nil
}
