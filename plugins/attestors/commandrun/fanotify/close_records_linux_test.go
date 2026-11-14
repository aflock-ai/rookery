// jade:ring local
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"crypto/sha256"
	"path/filepath"
	"testing"
)

// recordFor is the one close-write record kept for path.
func recordFor(t *testing.T, h *Handler, path string) CloseWrite {
	t.Helper()
	var got []CloseWrite
	for _, c := range h.CloseWrites() {
		if c.Path == path {
			got = append(got, c)
		}
	}
	if len(got) != 1 {
		t.Fatalf("%s: want one close-write record, got %+v", path, got)
	}
	return got[0]
}

// Rule 2 of #18055 needs a close-write digest for a build-written file
// outside the workspace (the zig cache, /tmp/go-build): bound to the file it
// hashed and to the CLOCK_MONOTONIC window of the hash. Such a file is no
// product.
func TestCloseWriteOutsideTheWorkspaceKeepsARecordNotAProduct(t *testing.T) {
	ws, out := t.TempDir(), t.TempDir()
	h := newCloseWriteHandler(t, ws)
	leader := startAdmittedGroupLeader(t, h)
	p := filepath.Join(out, "manifest.txt")
	writeFile(t, p, finalDigestV2)
	before := monotonicNs()
	deliverCloseWrite(t, h, p, leader.Process.Pid)
	after := monotonicNs()

	c := recordFor(t, h, p)
	ino := inoOf(t, p)
	if !c.HasDigest || c.Digest != sha256.Sum256(finalDigestV2) || c.Reason != "" {
		t.Errorf("record %+v does not carry the file's digest", c)
	}
	if c.Ino != ino || c.Dev == 0 {
		t.Errorf("record names dev %d ino %d, the file is ino %d", c.Dev, c.Ino, ino)
	}
	if c.StartNs < before || c.EndNs < c.StartNs || c.EndNs > after {
		t.Errorf("hash window [%d, %d] is not inside the delivery [%d, %d]", c.StartNs, c.EndNs, before, after)
	}
	if _, product := h.CloseWriteDigests()[p]; product {
		t.Errorf("%s, outside the workspace, became a product", p)
	}

	// Inside the workspace: a product, and a record too.
	q := filepath.Join(ws, "out.bin")
	writeFile(t, q, finalDigestV1)
	deliverCloseWrite(t, h, q, leader.Process.Pid)
	if c := recordFor(t, h, q); !c.HasDigest || c.Digest != sha256.Sum256(finalDigestV1) {
		t.Errorf("workspace record %+v", c)
	}
	if got := h.CloseWriteDigests()[q]; got != sha256.Sum256(finalDigestV1) {
		t.Errorf("workspace product digest %x", got)
	}
}

// A file over the cap outside the workspace is not hashed: its record says
// so, with no digest. Inside the workspace the cap does not apply.
func TestCloseWriteOverTheCapSaysSo(t *testing.T) {
	ws, out := t.TempDir(), t.TempDir()
	h := newCloseWriteHandler(t, ws)
	h.closeCap = int64(len(finalDigestV1))
	leader := startAdmittedGroupLeader(t, h)
	big := filepath.Join(out, "a.out")
	writeFile(t, big, finalDigestV2)
	deliverCloseWrite(t, h, big, leader.Process.Pid)
	c := recordFor(t, h, big)
	if c.HasDigest || c.Reason != overCap(int64(len(finalDigestV2))) {
		t.Errorf("over-cap record %+v", c)
	}
	inside := filepath.Join(ws, "big.bin")
	writeFile(t, inside, finalDigestV2)
	deliverCloseWrite(t, h, inside, leader.Process.Pid)
	if c := recordFor(t, h, inside); !c.HasDigest {
		t.Errorf("a workspace file was capped: %+v", c)
	}
}

// The cap comes from the environment when the handler sets none.
func TestCloseWriteCapFromTheEnvironment(t *testing.T) {
	h := &Handler{}
	t.Setenv(EnvVarCloseWriteCap, "")
	if got := h.capBytes(); got != DefaultCloseWriteCap {
		t.Errorf("default cap %d", got)
	}
	t.Setenv(EnvVarCloseWriteCap, "4096")
	if got := h.capBytes(); got != 4096 {
		t.Errorf("env cap %d", got)
	}
	for _, bad := range []string{"0", "-1", "x"} {
		t.Setenv(EnvVarCloseWriteCap, bad)
		if got := h.capBytes(); got != DefaultCloseWriteCap {
			t.Errorf("%q: cap %d", bad, got)
		}
	}
}

// A record names its file's generation by CloseGeneration, read from the
// event's own descriptor.
func TestCloseWriteRecordNamesTheGeneration(t *testing.T) {
	ws, out := t.TempDir(), t.TempDir()
	h := newCloseWriteHandler(t, ws)
	h.CloseGeneration = func(fd int, ino uint64) (uint32, bool) { return uint32(ino%1000 + 1), true } //nolint:gosec // test stub
	leader := startAdmittedGroupLeader(t, h)
	p := filepath.Join(out, "z")
	writeFile(t, p, finalDigestV1)
	deliverCloseWrite(t, h, p, leader.Process.Pid)
	if c := recordFor(t, h, p); c.Gen != uint32(inoOf(t, p)%1000+1) { //nolint:gosec // test stub
		t.Errorf("record generation %d", c.Gen)
	}
}
