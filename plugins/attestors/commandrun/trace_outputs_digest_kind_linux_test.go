// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

//go:build linux

package commandrun

import (
	"crypto/sha256"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

// Each TraceOutputs construction site sets the digest kind from the digest it
// holds, never from its Source string (product-digest-provenance.md section 10,
// Decided item 6). One fixture per row of the section 10.1 table; a site not
// yet migrated is not listed here and leaves the kind empty.
func TestTraceOutputs_DigestKindIsSetWhereTheDigestIsTaken(t *testing.T) {
	const content = "final bytes"
	cases := []struct {
		name       string
		site       func(t *testing.T) (*CommandRun, string)
		wantSource string
		wantDigest bool
		wantKind   attestation.DigestKind
	}{{
		// :4196, the kernel hashed the file at close.
		name: "fanotify-close-write",
		site: func(t *testing.T) (*CommandRun, string) {
			dir, start := identityWorkspace(t)
			p := filepath.Join(dir, "bin")
			writeProduct(t, p, content)
			return &CommandRun{traceeWorkdir: dir, traceStartTime: start,
				fanotifyProductDigests: map[string][32]byte{p: sha256.Sum256([]byte(content))}}, p
		},
		wantSource: "fanotify-close-write", wantDigest: true, wantKind: attestation.DigestKindClose,
	}, {
		// :4206, the close-write digest went stale and the file is not one
		// the trace saw written: no digest, so no kind; the product attestor
		// re-hashes it by name.
		name: "fanotify-close-write-unresolved, nil",
		site: func(t *testing.T) (*CommandRun, string) {
			dir, start := identityWorkspace(t)
			p := filepath.Join(dir, "lib.a")
			writeProduct(t, p, content)
			return &CommandRun{traceeWorkdir: dir, traceStartTime: start, writtenFilesSeen: true,
				resolvedTraceBackend: TraceBackendEBPF, Processes: []ProcessInfo{{ProcessID: 1}},
				fanotifyUnresolvedProducts: map[string]bool{p: true}}, p
		},
		wantSource: "fanotify-close-write-unresolved", wantDigest: false, wantKind: "",
	}, {
		// :4234, the same stale close-write, but the file is the inode the
		// trace saw written: hashed here through the checked descriptor.
		// Same Source string as the nil row, a different kind.
		name: "fanotify-close-write-unresolved, descriptor read",
		site: func(t *testing.T) (*CommandRun, string) {
			dir, start := identityWorkspace(t)
			p := filepath.Join(dir, "lib.a")
			writeProduct(t, p, content)
			proc := ProcessInfo{ProcessID: 1, writtenInodes: map[fileID]struct{}{idOf(t, p): {}}}
			return &CommandRun{traceeWorkdir: dir, traceStartTime: start, writtenFilesSeen: true,
				resolvedTraceBackend: TraceBackendEBPF, Processes: []ProcessInfo{proc},
				fanotifyUnresolvedProducts: map[string]bool{p: true}}, p
		},
		wantSource: "fanotify-close-write-unresolved", wantDigest: true, wantKind: attestation.DigestKindExitHash,
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rc, p := tc.site(t)
			got, ok := rc.TraceOutputs()[p]
			if !ok {
				t.Fatalf("%s is not a product", p)
			}
			if got.Source != tc.wantSource {
				t.Fatalf("source = %q, want %q", got.Source, tc.wantSource)
			}
			if (got.Digest != nil) != tc.wantDigest {
				t.Fatalf("digest = %v, want present=%v", got.Digest, tc.wantDigest)
			}
			if tc.wantDigest && got.Digest["sha256"] != hexSum(content) {
				t.Fatalf("digest = %v, want %s", got.Digest, hexSum(content))
			}
			if got.DigestKind != tc.wantKind {
				t.Fatalf("digest kind = %q, want %q", got.DigestKind, tc.wantKind)
			}
		})
	}
}
