// jade:ring local
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// A kernel before 6.0 (RHEL 8's 4.18) rejects FAN_MARK_IGNORE with EINVAL.
// The handler then marks with FAN_MARK_IGNORED_MASK, which every fanotify
// kernel takes and which means the same for a file's inode mark, and keeps
// using it: one rejected call per handler, not one per inode (#15560).
func TestIgnoreMarkFallsBackToTheIgnoredMaskWhenTheKernelRejectsFanMarkIgnore(t *testing.T) {
	var calls []uint
	prev := fanotifyMark
	fanotifyMark = func(_ int, flags uint, _ uint64, _ int, _ string) error {
		calls = append(calls, flags)
		if flags&unix.FAN_MARK_IGNORE == unix.FAN_MARK_IGNORE {
			return unix.EINVAL
		}
		return nil
	}
	t.Cleanup(func() { fanotifyMark = prev })

	h := &Handler{ignoredInodes: map[uint64]struct{}{}}
	h.maybeIgnoreInode(1, "/w/a")
	h.maybeIgnoreInode(2, "/w/b")

	add := uint(unix.FAN_MARK_ADD)
	want := []uint{add | unix.FAN_MARK_IGNORE, add | unix.FAN_MARK_IGNORED_MASK, add | unix.FAN_MARK_IGNORED_MASK}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("mark flags = %#x, want %#x", calls, want)
	}
	if s := h.GetStats(); s.IgnoreMarksAdded != 2 || s.IgnoreMarkErrors != 0 {
		t.Fatalf("IgnoreMarksAdded=%d IgnoreMarkErrors=%d, want 2 and 0", s.IgnoreMarksAdded, s.IgnoreMarkErrors)
	}
}

// A kernel that takes FAN_MARK_IGNORE gets only FAN_MARK_IGNORE.
func TestIgnoreMarkUsesFanMarkIgnoreWhereTheKernelTakesIt(t *testing.T) {
	var calls []uint
	prev := fanotifyMark
	fanotifyMark = func(_ int, flags uint, _ uint64, _ int, _ string) error {
		calls = append(calls, flags)
		return nil
	}
	t.Cleanup(func() { fanotifyMark = prev })

	h := &Handler{ignoredInodes: map[uint64]struct{}{}}
	h.maybeIgnoreInode(1, "/w/a")
	h.maybeIgnoreInode(2, "/w/b")

	f := uint(unix.FAN_MARK_ADD | unix.FAN_MARK_IGNORE)
	if want := []uint{f, f}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("mark flags = %#x, want %#x", calls, want)
	}
}
