// jade:ring local
// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"errors"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

type markCall struct {
	flags uint
	path  string
}

// fakeMarks replaces the kernel mark call; it never touches the kernel.
func fakeMarks(t *testing.T, fail map[string]bool) *[]markCall {
	t.Helper()
	var calls []markCall
	prev := fanotifyMark
	fanotifyMark = func(_ int, flags uint, _ uint64, _ int, path string) error {
		calls = append(calls, markCall{flags, path})
		if fail[path] {
			return errors.New("EINVAL")
		}
		return nil
	}
	t.Cleanup(func() { fanotifyMark = prev })
	return &calls
}

// The host-freeze bug: a FAN_MARK_FILESYSTEM mark hooks every process on the
// superblock, so a stalled handler blocks sshd. Every mark must be a mount
// mark, the primary first, the rest in order.
func TestMarkMountsNeverMarksAFilesystem(t *testing.T) {
	calls := fakeMarks(t, nil)
	if err := markMounts(3, unix.FAN_OPEN_PERM, "/work", []string{"/", "/usr", "/work"}); err != nil {
		t.Fatal(err)
	}
	want := []markCall{
		{unix.FAN_MARK_ADD | unix.FAN_MARK_MOUNT, "/work"},
		{unix.FAN_MARK_ADD | unix.FAN_MARK_MOUNT, "/"},
		{unix.FAN_MARK_ADD | unix.FAN_MARK_MOUNT, "/usr"},
	}
	if !reflect.DeepEqual(*calls, want) {
		t.Fatalf("marks = %+v, want %+v", *calls, want)
	}
	for _, c := range *calls {
		if c.flags&unix.FAN_MARK_FILESYSTEM != 0 {
			t.Fatalf("FAN_MARK_FILESYSTEM used on %q", c.path)
		}
	}
}

// A mount mark that fails must not fall back to a filesystem mark: the old
// markFilesystemOrMount did the reverse. The workspace mount is required.
func TestMarkMountsPrimaryFailureIsAnErrorWithNoFallback(t *testing.T) {
	calls := fakeMarks(t, map[string]bool{"/work": true})
	if err := markMounts(3, unix.FAN_OPEN_PERM, "/work", []string{"/"}); err == nil {
		t.Fatal("a failed workspace mark must fail New")
	}
	for _, c := range *calls {
		if c.flags&unix.FAN_MARK_FILESYSTEM != 0 {
			t.Fatalf("fell back to FAN_MARK_FILESYSTEM on %q", c.path)
		}
	}
}

// Extra mounts are best-effort: a mount the kernel will not mark is skipped,
// and a read through it surfaces as an eBPF gap, never as a filesystem mark.
func TestMarkMountsExtraFailureIsSkipped(t *testing.T) {
	calls := fakeMarks(t, map[string]bool{"/run/user/1000": true})
	if err := markMounts(3, unix.FAN_OPEN_PERM, "/work", []string{"/run/user/1000", "/"}); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 3 {
		t.Fatalf("marks = %+v, want 3 mount marks", *calls)
	}
}
