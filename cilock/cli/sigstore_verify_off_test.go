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

//go:build !sigstore_verify

package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSigstoreCommandsRefuseWithoutTheTag pins the default build:
// verify-bundle stays on the CLI surface but refuses, naming the build tag,
// and never prints a verdict. Every argument is valid, so nothing else can be
// the reason, and no input is read first: the bundle path does not exist.
func TestSigstoreCommandsRefuseWithoutTheTag(t *testing.T) {
	artifact := filepath.Join(t.TempDir(), "artifact")
	if err := os.WriteFile(artifact, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		command string
		args    []string
	}{
		{"verify-bundle identity", "cilock verify-bundle", []string{"verify-bundle",
			"--bundle", filepath.Join(t.TempDir(), "missing.sigstore.json"),
			"--certificate-identity", "https://github.com/acme/app/.github/workflows/release.yml@refs/tags/v1",
			"--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", artifact}},
		{"verify-bundle key", "cilock verify-bundle", []string{"verify-bundle",
			"--bundle", filepath.Join(t.TempDir(), "missing.sigstore.json"), "--key", filepath.Join(t.TempDir(), "k.pem"),
			"sha256:" + strings.Repeat("0", 64)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := New()
			var stdout, stderr bytes.Buffer
			root.SetOut(&stdout)
			root.SetErr(&stderr)
			root.SetArgs(tc.args)
			err := root.Execute()
			if err == nil {
				t.Fatalf("%s succeeded in a build without -tags %s; stdout %q", tc.command, sigstoreVerifyTag, stdout.String())
			}
			want := errSigstoreVerifyNotBuilt(tc.command).Error()
			if err.Error() != want {
				t.Errorf("error = %q\nwant    %q", err, want)
			}
			if !strings.Contains(err.Error(), "-tags "+sigstoreVerifyTag) {
				t.Errorf("error %q does not name the build tag", err)
			}
			if strings.Contains(stdout.String(), "Verified OK") || strings.Contains(stdout.String(), "kind:") {
				t.Errorf("printed a verdict or a policy: %q", stdout.String())
			}
		})
	}
}

// TestKyvernoPolicyIsInTheDefaultBuild pins the other half: kyverno policy
// renders its trusted root without sigstore-go, so the default build runs it.
// It must reach the platform (which fails here) rather than refuse for the
// build tag.
func TestKyvernoPolicyIsInTheDefaultBuild(t *testing.T) {
	// Plain http on loopback, the one place cilock accepts it for trust
	// material, so the request reaches the handler.
	var hits int
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer platform.Close()

	root := New()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"kyverno", "policy", "--keyless",
		"--platform-url", platform.URL, "--image", "registry.example.com/acme/*",
		"--policy-digest", strings.Repeat("a", 64)})
	err := root.Execute()
	if err == nil {
		t.Fatalf("kyverno policy succeeded against a failing platform; stdout %q", stdout.String())
	}
	if strings.Contains(err.Error(), "-tags "+sigstoreVerifyTag) {
		t.Fatalf("kyverno policy refused for the build tag: %v", err)
	}
	if hits == 0 {
		t.Errorf("kyverno policy never asked the platform for its trust (err %v)", err)
	}
}
