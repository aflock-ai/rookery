// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package commandrun

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// TestTraceOutputs_FanotifyCloseWriteIsAuthoritativeProduct verifies that
// FAN_CLOSE_WRITE digests — the kernel-hashed FINAL content of files the
// tracee wrote and closed — are emitted as products and OVERRIDE any prior
// (lossy write-tap / witness-only) entry for the same path. This is the
// zero-drop product-content path that doesn't depend on the eBPF write-tap.
func TestTraceOutputs_FanotifyCloseWriteIsAuthoritativeProduct(t *testing.T) {
	// The file is on disk: a close-write path gone at export is a deleted
	// temp file, not a product (dropDeleted).
	work := t.TempDir()
	p := filepath.Join(work, "hugo-bin")
	content := []byte("final linked binary bytes")
	if err := os.WriteFile(p, content, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	wantHex := hex.EncodeToString(sum[:])

	rc := &CommandRun{
		traceeWorkdir:          work,
		fanotifyProductDigests: map[string][32]byte{p: sum},
	}

	out := rc.TraceOutputs()

	entry, ok := out[p]
	if !ok {
		t.Fatalf("FAN_CLOSE_WRITE product was not emitted; out=%v", out)
	}
	if entry.Source != "fanotify-close-write" {
		t.Fatalf("expected source fanotify-close-write, got %q", entry.Source)
	}
	got := entry.Digest["sha256"]
	if got != wantHex {
		t.Fatalf("close-write product digest = %q, want %q (final content hash)", got, wantHex)
	}
}

// TestTraceOutputs_UnresolvedCloseWriteCarriesNoDigest: a written file whose
// close-write digest went stale (#12244) must reach the product attestor with
// NO digest, overriding the write-tap entry as well, so the surviving bytes
// are hashed. Emitting any captured digest here would bind the product to an
// intermediate version of the file.
func TestTraceOutputs_UnresolvedCloseWriteCarriesNoDigest(t *testing.T) {
	work := t.TempDir()
	p := filepath.Join(work, "lib.a")
	if err := os.WriteFile(p, []byte("!<arch>\nmore"), 0o644); err != nil {
		t.Fatal(err)
	}
	header := sha256.Sum256([]byte("!<arch>\n"))
	rc := &CommandRun{
		traceeWorkdir:              work,
		fanotifyUnresolvedProducts: map[string]bool{p: true},
		Processes: []ProcessInfo{{
			WrittenDigests: map[string]cryptoutil.DigestSet{
				p: {cryptoutil.DigestValue{Hash: crypto.SHA256}: hex.EncodeToString(header[:])},
			},
		}},
	}

	entry, ok := rc.TraceOutputs()[p]
	if !ok {
		t.Fatalf("unresolved written file dropped from the product set")
	}
	if entry.Digest != nil {
		t.Fatalf("unresolved written file carries digest %v; want nil so its final bytes are hashed", entry.Digest)
	}
	if entry.Source != "fanotify-close-write-unresolved" {
		t.Fatalf("source = %q", entry.Source)
	}
}
