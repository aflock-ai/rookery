// jade:ring local
// Copyright 2026 The Rookery Contributors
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

//go:build linux

package commandrun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

// A Go build reads its dependencies from the module cache ($GOMODCACHE,
// .../go/pkg/mod/<module>@<version>/...) and its compiled packages from
// GOCACHE (.cache/go-build/...), both filled by an earlier, untraced step
// and read-only (0444). Those reads are the dependency evidence a
// vulnerability match runs on. The default cache patterns name both trees,
// and they exist to classify what a build WROTE (a cache entry is no
// product); they must never drop what it READ. Measured on the gtcorp
// corpus (moby-spdystream, kernel 7.0): ptrace recorded 3,029 module-cache
// materials, eBPF+fanotify 0, with cacheReadsSkipped 16,846.
func TestReadsUnderTheCachePatternsAreMaterials(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Geteuid() != 0 {
		t.Skip("tracing needs root")
	}
	for _, tc := range []struct{ name, mode, fanotify string }{
		{"ptrace", traceModeNamePtrace, "off"},
		{"ebpf", "ebpf", "off"},
		{"ebpf+fanotify", "ebpf", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useTraceMode(t, tc.mode)
			t.Setenv(EnvVarFanotify, tc.fanotify)
			base := t.TempDir()
			if err := os.Chmod(base, 0o755); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
				t.Fatal(err)
			}
			ws := filepath.Join(base, "ws")
			files := map[string]string{
				filepath.Join(base, "gopath", "go", "pkg", "mod", "example.com", "dep@v1.2.3", "dep.go"): "package dep // the dependency\n",
				filepath.Join(base, "home", ".cache", "go-build", "ab", "ab01-d"):                        "compiled package\n",
			}
			if err := os.MkdirAll(ws, 0o777); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
				t.Fatal(err)
			}
			script := ""
			for p, body := range files {
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // readable by the tracee
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o444); err != nil { //nolint:gosec // read-only, as the module cache is
					t.Fatal(err)
				}
				script += "cat '" + p + "' >/dev/null; "
			}
			actx, err := attestation.NewContext("cache-reads",
				[]attestation.Attestor{},
				attestation.WithContext(context.Background()),
				attestation.WithWorkingDir(ws),
				attestation.WithHashes(defaultHashes()),
				attestation.WithCachePatternOptions(attestation.CachePatternOptions{DisableSystemQuery: true}),
			)
			if err != nil {
				t.Fatal(err)
			}
			rc := New(WithCommand([]string{"/bin/sh", "-c", script}), WithTracing(true), WithSilent(true))
			if err := rc.Attest(actx); err != nil {
				t.Fatalf("attest: %v", err)
			}
			inputs := rc.TraceInputs()
			for p, body := range files {
				sum := sha256.Sum256([]byte(body))
				want := hex.EncodeToString(sum[:])
				got, ok := inputs[p]
				if !ok {
					t.Errorf("%s was read and is no material (cache reads recorded %d)", p, rc.cacheReadsRecorded)
					continue
				}
				if got.Digest["sha256"] != want {
					t.Errorf("%s material digest %v, want sha256 %s", p, got.Digest, want)
				}
			}
		})
	}
}
