// jade:ring local

// Copyright 2026 TestifySec, Inc.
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

package tlog_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/modfile"
)

// upstreamPin is UPSTREAM.json: the upstream versions this fork mirrors.
// cilock's go.mod must select the same versions (the ratchet in
// cilock/internal/sigstorebundle/slim_pin_test.go), so a bump has to edit
// this file, which puts this module, and the parity tests, in the ring.
type upstreamPin struct {
	SigstoreGo string `json:"sigstore_go"`
	Rekor      string `json:"rekor"`
	EntrySHA   string `json:"upstream_tlog_entry_go_sha256"`
}

func readPin(t *testing.T) upstreamPin {
	t.Helper()
	raw, err := os.ReadFile("../../UPSTREAM.json")
	if err != nil {
		t.Fatal(err)
	}
	var p upstreamPin
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	if p.SigstoreGo == "" || p.Rekor == "" || len(p.EntrySHA) != 64 {
		t.Fatalf("UPSTREAM.json is incomplete: %+v", p)
	}
	return p
}

// TestOracleIsUpstreamEntryGo: the parity oracle is upstream's
// pkg/tlog/entry.go byte for byte, its package clause aside. A bump replaces
// the file and the hash together.
func TestOracleIsUpstreamEntryGo(t *testing.T) {
	p := readPin(t)
	raw, err := os.ReadFile("internal/upstream/entry.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if strings.Count(src, "\npackage upstream\n") != 1 {
		t.Fatal("internal/upstream/entry.go must declare package upstream exactly once")
	}
	sum := sha256.Sum256([]byte(strings.Replace(src, "\npackage upstream\n", "\npackage tlog\n", 1)))
	if got := hex.EncodeToString(sum[:]); got != p.EntrySHA {
		t.Fatalf("internal/upstream/entry.go is not sigstore-go %s pkg/tlog/entry.go: sha256 %s, UPSTREAM.json pins %s", p.SigstoreGo, got, p.EntrySHA)
	}
}

// forkOwned are the files this fork wrote or changed. Every other file in the
// module must be upstream's byte for byte, so a reviewer reads only these.
var forkOwned = map[string]bool{
	"README.md": true, "UPSTREAM.json": true, "go.mod": true, "go.sum": true,
	"pkg/testing/ca/ca.go": true,
	"pkg/tlog/entry.go":    true, "pkg/tlog/rekorv1.go": true,
	"pkg/tlog/parity_test.go": true, "pkg/tlog/upstream_pin_test.go": true,
	"pkg/tlog/internal/upstream/doc.go": true, "pkg/tlog/internal/upstream/entry.go": true,
	// ML-DSA (#24619).
	"pkg/mldsasig/mldsasig.go": true, "pkg/mldsasig/mldsa.go": true,
	"pkg/mldsasig/mldsa_go126.go": true, "pkg/mldsasig/mldsa_test.go": true,
	"pkg/root/trusted_root.go": true, "pkg/verify/signature.go": true,
	"pkg/verify/mldsa_test.go": true, "pkg/mldsasig/testdata/mldsa65-selfsigned.der": true,
	// Composite ML-DSA (#24619).
	"pkg/mldsasig/composite.go": true, "pkg/mldsasig/testdata/mldsa65-ecdsa-p256-leaf.der": true,
	"pkg/root/composite_chain.go": true, "pkg/root/certificate_authority.go": true,
	"pkg/verify/composite_test.go": true,
}

// TestVendoredFilesAreUpstream: every file outside forkOwned is listed in
// UPSTREAM.json with its upstream sha256, and matches it.
func TestVendoredFilesAreUpstream(t *testing.T) {
	raw, err := os.ReadFile("../../UPSTREAM.json")
	if err != nil {
		t.Fatal(err)
	}
	var pin struct {
		Verbatim map[string]string `json:"verbatim_sha256"`
	}
	if err := json.Unmarshal(raw, &pin); err != nil {
		t.Fatal(err)
	}
	if len(pin.Verbatim) == 0 {
		t.Fatal("UPSTREAM.json lists no verbatim files")
	}
	seen := map[string]bool{}
	err = filepath.WalkDir("../..", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel("../..", p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if forkOwned[rel] {
			return nil
		}
		want, ok := pin.Verbatim[rel]
		if !ok {
			t.Errorf("%s is neither upstream (UPSTREAM.json verbatim_sha256) nor fork-owned", rel)
			return nil
		}
		seen[rel] = true
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != want {
			t.Errorf("%s differs from upstream sigstore-go: edit it only as a fork-owned file", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for rel := range pin.Verbatim {
		if !seen[rel] {
			t.Errorf("UPSTREAM.json lists %s, which is missing", rel)
		}
	}
}

// TestForkRequiresThePinnedRekor: the parity tests run against the rekor this
// module requires, which must be the one UPSTREAM.json names.
func TestForkRequiresThePinnedRekor(t *testing.T) {
	p := readPin(t)
	raw, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	f, err := modfile.Parse("go.mod", raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range f.Require {
		if r.Mod.Path == "github.com/sigstore/rekor" {
			if r.Mod.Version != p.Rekor {
				t.Fatalf("go.mod requires rekor %s, UPSTREAM.json pins %s", r.Mod.Version, p.Rekor)
			}
			return
		}
	}
	t.Fatal("go.mod does not require github.com/sigstore/rekor")
}
