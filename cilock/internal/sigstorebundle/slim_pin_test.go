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

package sigstorebundle

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strings"
	"testing"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/semver"
)

// TestSigstoreGoSlimMatchesTheSelectedVersions is the bump ratchet for
// security-patches/sigstore-go-slim. cilock links that fork in place of
// sigstore-go, and the fork reproduces rekor's Rekor v1 entry handling, so
// the parity tests in the fork only mean something for the sigstore-go and
// rekor versions they were run against. A go.mod bump of either one fails
// here until UPSTREAM.json names the new versions; editing it puts the fork
// module, and with it the upstream-vs-fork parity tests, in the ring.
func TestSigstoreGoSlimMatchesTheSelectedVersions(t *testing.T) {
	raw, err := os.ReadFile("../../../security-patches/sigstore-go-slim/UPSTREAM.json")
	if err != nil {
		t.Fatal(err)
	}
	var pin struct {
		SigstoreGo string `json:"sigstore_go"`
		Rekor      string `json:"rekor"`
	}
	if err := json.Unmarshal(raw, &pin); err != nil {
		t.Fatal(err)
	}
	gomod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	f, err := modfile.Parse("go.mod", gomod, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"github.com/sigstore/sigstore-go": pin.SigstoreGo, "github.com/sigstore/rekor": pin.Rekor}
	for _, r := range f.Require {
		if v, ok := want[r.Mod.Path]; ok {
			if r.Mod.Version != v {
				t.Errorf("go.mod selects %s %s but security-patches/sigstore-go-slim mirrors %s: re-run the fork's parity tests against %s and update UPSTREAM.json",
					r.Mod.Path, r.Mod.Version, v, r.Mod.Version)
			}
			delete(want, r.Mod.Path)
		}
	}
	for p := range want {
		t.Errorf("go.mod does not require %s", p)
	}
	replaced := false
	for _, r := range f.Replace {
		if r.Old.Path == "github.com/sigstore/sigstore-go" {
			replaced = r.New.Path == "../security-patches/sigstore-go-slim" && r.New.Version == ""
		}
	}
	if !replaced {
		t.Error("go.mod must replace github.com/sigstore/sigstore-go with ../security-patches/sigstore-go-slim")
	}

	gowork, err := os.ReadFile("../../../go.work")
	if err != nil {
		t.Fatal(err)
	}
	pinned := map[string]string{"github.com/sigstore/sigstore-go": pin.SigstoreGo, "github.com/sigstore/rekor": pin.Rekor}
	for _, e := range workspaceDrift(t, gowork, "../../..", pinned) {
		t.Error(e)
	}
}

// workspaceDrift reports what would make a build in the rookery workspace
// select a sigstore-go or rekor other than the pinned one. `go build -tags
// sigstore_verify ./cmd/cilock` run inside the checkout uses go.work, where
// minimal version selection takes the highest requirement of any workspace
// module, so another module requiring a newer rekor moves cilock onto a
// version the parity tests never saw, and a go.work replace overrides
// cilock's own. It reads the go.mod of every module go.work uses; a raise
// that reaches the workspace only through a dependency's go.mod, and so
// appears in no workspace go.mod, is outside what it can see.
func workspaceDrift(t *testing.T, gowork []byte, root string, pinned map[string]string) []string {
	t.Helper()
	w, err := modfile.ParseWork("go.work", gowork, nil)
	if err != nil {
		t.Fatal(err)
	}
	var drift []string
	for _, r := range w.Replace {
		if _, ok := pinned[r.Old.Path]; ok {
			drift = append(drift, fmt.Sprintf("go.work replaces %s with %s %s: the workspace build would not link the version security-patches/sigstore-go-slim mirrors",
				r.Old.Path, r.New.Path, r.New.Version))
		}
	}
	for _, u := range w.Use {
		name := path.Join(u.Path, "go.mod")
		raw, err := os.ReadFile(path.Join(root, name))
		if err != nil {
			t.Fatalf("go.work uses %s: %v", u.Path, err)
		}
		f, err := modfile.ParseLax(name, raw, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, r := range f.Require {
			if v, ok := pinned[r.Mod.Path]; ok && semver.Compare(r.Mod.Version, v) > 0 {
				drift = append(drift, fmt.Sprintf("%s requires %s %s, above the %s security-patches/sigstore-go-slim mirrors, so the go.work build of cilock selects it: re-run the fork's parity tests against %s and update UPSTREAM.json",
					name, r.Mod.Path, r.Mod.Version, v, r.Mod.Version))
			}
		}
	}
	return drift
}

// TestWorkspaceDriftFindsARaisedRekor plants a workspace module that requires
// a newer rekor, and a go.work replace, and expects both reported.
func TestWorkspaceDriftFindsARaisedRekor(t *testing.T) {
	root := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.MkdirAll(path.Dir(path.Join(root, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("same/go.mod", "module example.com/same\n\ngo 1.26\n\nrequire github.com/sigstore/rekor v1.5.3\n")
	write("older/go.mod", "module example.com/older\n\ngo 1.26\n\nrequire github.com/sigstore/rekor v1.4.0\n")
	write("newer/go.mod", "module example.com/newer\n\ngo 1.26\n\nrequire github.com/sigstore/rekor v1.5.4 // indirect\n")
	pinned := map[string]string{"github.com/sigstore/sigstore-go": "v1.3.0", "github.com/sigstore/rekor": "v1.5.3"}

	clean := workspaceDrift(t, []byte("go 1.26\n\nuse (\n\t./same\n\t./older\n)\n"), root, pinned)
	if len(clean) != 0 {
		t.Fatalf("pinned and older requirements reported as drift: %q", clean)
	}
	got := workspaceDrift(t, []byte("go 1.26\n\nuse (\n\t./same\n\t./newer\n)\n\nreplace github.com/sigstore/sigstore-go => ./elsewhere\n"), root, pinned)
	if len(got) != 2 || !strings.Contains(strings.Join(got, "\n"), "newer/go.mod requires github.com/sigstore/rekor v1.5.4") ||
		!strings.Contains(strings.Join(got, "\n"), "go.work replaces github.com/sigstore/sigstore-go") {
		t.Fatalf("want the raised rekor and the go.work replace, got %q", got)
	}
}
