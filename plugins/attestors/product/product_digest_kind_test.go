// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

// jade:ring local

package product

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

// The product attestor keeps the digest kind the trace set where it kept the
// trace's digest, sets attest-hash where it re-reads a path by name because
// the trace left no usable digest, and walk where walk mode hashed the tree
// (product-digest-provenance.md section 10.3). A product with no digest has
// no kind.
func TestFromCaptureEntries_DigestKind(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "app.bin")
	require.NoError(t, os.WriteFile(file, []byte("deliverable"), 0o644))
	traced := map[string]string{"sha256": "aa"}
	sum := sha256.Sum256([]byte("deliverable"))
	rehashed := hex.EncodeToString(sum[:])

	cases := []struct {
		name       string
		path       string
		entry      attestation.CaptureEntry
		mustExist  bool
		wantDigest bool
		wantKind   attestation.DigestKind
	}{
		{"trace digest kept, close", file, attestation.CaptureEntry{Digest: traced, Source: "fanotify-close-write", DigestKind: attestation.DigestKindClose}, true, true, attestation.DigestKindClose},
		{"trace digest kept, write-tap", file, attestation.CaptureEntry{Digest: traced, Source: "trace-write-tap", DigestKind: attestation.DigestKindWriteTap}, true, true, attestation.DigestKindWriteTap},
		{"trace digest kept, exit-hash", file, attestation.CaptureEntry{Digest: traced, Source: "trace-mtime-survivor", DigestKind: attestation.DigestKindExitHash}, true, true, attestation.DigestKindExitHash},
		// product.go:909-910: nil digest, re-hashed by name.
		{"nil digest re-hashed", file, attestation.CaptureEntry{Digest: nil, Source: "trace-write-only"}, true, true, attestation.DigestKindAttestHash},
		// product.go:913-916: a digest that does not parse, re-hashed by
		// name; whatever kind the trace gave the unusable digest is not kept.
		{"unparseable digest re-hashed", file, attestation.CaptureEntry{Digest: map[string]string{"md4": "aa"}, Source: "trace-write-tap", DigestKind: attestation.DigestKindWriteTap}, true, true, attestation.DigestKindAttestHash},
		// A directory is never hashed: witness-only, no kind.
		{"nil digest, not a regular file", dir, attestation.CaptureEntry{Digest: nil, Source: "trace-mtime-survivor"}, true, false, ""},
		// Gone, with removed files asked for: listed with no digest, no kind.
		{"gone at attestation", filepath.Join(dir, "gone"), attestation.CaptureEntry{Digest: nil, Source: "trace-write-only"}, false, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := fromCaptureEntries(map[string]attestation.CaptureEntry{tc.path: tc.entry}, tc.mustExist)[tc.path]
			require.True(t, ok, "not a product")
			require.Equal(t, tc.wantDigest, got.Digest != nil, "digest %v", got.Digest)
			if tc.wantDigest {
				// A kept trace digest is the trace's value; a re-hash is the
				// file's own sha256.
				want := "aa"
				if tc.wantKind == attestation.DigestKindAttestHash {
					want = rehashed
				}
				require.Equal(t, want, got.Digest[cryptoutil.DigestValue{Hash: crypto.SHA256}], "digest %v", got.Digest)
			}
			require.Equal(t, tc.wantKind, got.DigestKind)
		})
	}
}

func TestFromDigestMap_DigestKindIsWalk(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "out.txt"), []byte("walked"), 0o644))
	ds := cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: "bb"}
	got := fromDigestMap(dir, map[string]cryptoutil.DigestSet{"out.txt": ds})["out.txt"]
	require.Equal(t, ds, got.Digest)
	require.Equal(t, attestation.DigestKindWalk, got.DigestKind)
}
