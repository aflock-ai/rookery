// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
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
	"testing"

	"github.com/aflock-ai/rookery/attestation/buildinputs"
)

// A committed symlink at the policy path, or at a directory on the way to
// it, never lets init --force write through it: the target survives.
func TestWritePolicyRefusesSymlinks(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(outside, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".cilock"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, ".cilock", "trace-policy.json")); err != nil {
		t.Fatal(err)
	}
	if err := writePolicy(root, defaultTracePolicy, buildinputs.Policy{}, true); err == nil {
		t.Error("a symlinked policy file was written through")
	}

	root2 := t.TempDir()
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(root2, ".cilock")); err != nil {
		t.Fatal(err)
	}
	if err := writePolicy(root2, ".cilock/notes.txt", buildinputs.Policy{}, true); err == nil {
		t.Error("a symlinked policy directory was written through")
	}

	if b, err := os.ReadFile(outside); err != nil || string(b) != "keep me" {
		t.Fatalf("the symlink target changed: %q, %v", b, err)
	}

	// A regular file is replaced with --force and refused without it.
	root3 := t.TempDir()
	if err := writePolicy(root3, defaultTracePolicy, buildinputs.Policy{}, false); err != nil {
		t.Fatal(err)
	}
	if err := writePolicy(root3, defaultTracePolicy, buildinputs.Policy{}, false); err == nil {
		t.Error("an existing policy was overwritten without --force")
	}
	if err := writePolicy(root3, defaultTracePolicy, buildinputs.Policy{}, true); err != nil {
		t.Errorf("--force could not replace a regular policy: %v", err)
	}
}
