// jade:ring local

//go:build sigstore_verify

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

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	conformanceDir      = "testdata/sigstore-conformance/bundle-verify"
	conformanceRoot     = "testdata/sigstore-conformance/public-good-trusted-root.json"
	conformanceIdentity = "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main"
	conformanceIssuer   = "https://token.actions.githubusercontent.com"
)

// TestVerifyBundleConformanceVectors runs every sigstore-conformance
// bundle-verify case through verify-bundle's own code path, the way the
// conformance suite drives a client (test/test_bundle.py: identity, issuer,
// key.pub and trusted_root.json per directory, a.txt as the default
// artifact). A case whose name ends in _fail must be refused; every other
// case must verify. Cases with no trusted_root.json get the pinned
// public-good root instead of a TUF fetch, so the test runs offline.
func TestVerifyBundleConformanceVectors(t *testing.T) {
	entries, err := os.ReadDir(conformanceDir)
	if err != nil {
		t.Fatal(err)
	}
	var cases, fails int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		cases++
		name := e.Name()
		dir := filepath.Join(conformanceDir, name)
		wantFail := strings.HasSuffix(name, "_fail")
		if wantFail {
			fails++
		}
		t.Run(name, func(t *testing.T) {
			o := verifyBundleOptions{bundle: filepath.Join(dir, "bundle.sigstore.json"), trustedRoot: conformanceRoot}
			if conformanceFileExists(filepath.Join(dir, "trusted_root.json")) {
				o.trustedRoot = filepath.Join(dir, "trusted_root.json")
			}
			if conformanceFileExists(filepath.Join(dir, "key.pub")) {
				o.key = filepath.Join(dir, "key.pub")
			} else {
				o.san, o.issuer = conformanceIdentity, conformanceIssuer
				if b, err := os.ReadFile(filepath.Join(dir, "identity")); err == nil {
					o.san = strings.TrimSpace(string(b))
				}
				if b, err := os.ReadFile(filepath.Join(dir, "issuer")); err == nil {
					o.issuer = strings.TrimSpace(string(b))
				}
			}
			artifact := filepath.Join(conformanceDir, "a.txt")
			if conformanceFileExists(filepath.Join(dir, "artifact")) {
				artifact = filepath.Join(dir, "artifact")
			}
			err := runVerifyBundle(o, artifact)
			switch {
			case wantFail && err == nil:
				t.Errorf("verified a bundle the conformance suite requires refusing (%s)", filepath.Join(dir, "README"))
			case !wantFail && err != nil:
				t.Errorf("refused a bundle the conformance suite requires verifying: %v", err)
			}
		})
	}
	// Both outcomes must be exercised, or a verifier that always answers one
	// way passes half the suite vacuously.
	if cases < 70 || fails == 0 || fails == cases {
		t.Fatalf("%d cases, %d expected to fail: the vendored vectors are missing", cases, fails)
	}
}

func conformanceFileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
