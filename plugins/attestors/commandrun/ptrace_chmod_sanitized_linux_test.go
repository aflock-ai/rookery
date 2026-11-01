// jade:ring local
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package commandrun

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A chmod's path comes from the tracee sanitized (readSyscallReg), and the
// walk that places it opens one raw name at a time. Walked as recorded, a
// name with an escape in it (an invalid byte, a backslash) named no file
// and the chmod went unplaced; placed, the readlink it returns is raw and
// reached the attestation as U+FFFD. The resolver walks the raw bytes and
// returns the recorded form, as openName and resolveAtPath do (#16341).
func TestChmodResolverWalksRawBytesAndRecordsSanitized(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ws-\xff\\cwd")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"f-\xff\xfe\xc3\x28nonutf8", "f-a\\b", "f-plain"} {
		raw := filepath.Join(dir, name)
		if err := os.WriteFile(raw, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		recorded := sanitizePath([]byte(raw))
		p := newDigestTestContext(t)
		got, ok := p.chmodResolver(true)(os.Getpid(), unix.AT_FDCWD, recorded, false)
		if !ok || got != recorded {
			t.Errorf("chmodResolver(%q) = %q, %v; want %q placed", raw, got, ok, recorded)
		}
		if p.pathsResolvedAtEntry != 0 {
			t.Errorf("chmodResolver(%q): pathsResolvedAtEntry = %d, want 0 (nothing moved the name)", raw, p.pathsResolvedAtEntry)
		}
	}
}
