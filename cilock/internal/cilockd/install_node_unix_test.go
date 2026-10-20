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

//go:build unix

package cilockd

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// self is an owner the test process may chown to without root.
func self() string { return strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()) }

func requireUnsafe(t *testing.T, what string, err error) {
	t.Helper()
	var re *RefusalError
	if !errors.As(err, &re) || re.Refusal.Code != CodeInstallUnsafePath {
		t.Fatalf("%s: %v, want %s", what, err, CodeInstallUnsafePath)
	}
}

// A Dir or File node is created when absent with exactly its mode and owner.
func TestApplyNodeCreatesWithModeAndOwner(t *testing.T) {
	root := t.TempDir()
	d := filepath.Join(root, "state")
	f := filepath.Join(root, "cilockd.log")
	if err := ApplyNode(Step{Dir: &Node{Path: d, Owner: self(), Mode: 0o711}}); err != nil {
		t.Fatal(err)
	}
	if err := ApplyNode(Step{File: &Node{Path: f, Owner: self(), Mode: 0o640}}); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{d: 0o711 | os.ModeDir, f: 0o640} {
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode() != want {
			t.Errorf("%s: %v %v, want %v", p, fi.Mode(), err, want)
		}
	}
	// Applying again to what is already right changes nothing and succeeds.
	if err := ApplyNode(Step{Dir: &Node{Path: d, Owner: self(), Mode: 0o711}}); err != nil {
		t.Fatal(err)
	}
}

// The #13856 review findings: root's chown, chmod and touch followed a
// symlink the daemon's account planted where a directory or the log file
// should be, and handed the target to that account. A node never follows a
// symlink and never adopts a file that has another name (a hard link), and the
// target is left exactly as it was.
func TestApplyNodeNeverFollowsAPlantedLink(t *testing.T) {
	root := t.TempDir()
	victim := filepath.Join(root, "victim")
	if err := os.WriteFile(victim, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	victimDir := filepath.Join(root, "victimdir")
	if err := os.Mkdir(victimDir, 0o700); err != nil {
		t.Fatal(err)
	}

	dirLink := filepath.Join(root, "public")
	if err := os.Symlink(victimDir, dirLink); err != nil {
		t.Fatal(err)
	}
	requireUnsafe(t, "dir at a symlink", ApplyNode(Step{Dir: &Node{Path: dirLink, Owner: self(), Mode: 0o755}}))

	fileLink := filepath.Join(root, "cilockd.log")
	if err := os.Symlink(victim, fileLink); err != nil {
		t.Fatal(err)
	}
	requireUnsafe(t, "file at a symlink", ApplyNode(Step{File: &Node{Path: fileLink, Owner: self(), Mode: 0o644}}))

	hard := filepath.Join(root, "hard.log")
	if err := os.Link(victim, hard); err != nil {
		t.Fatal(err)
	}
	requireUnsafe(t, "file with a second name", ApplyNode(Step{File: &Node{Path: hard, Owner: self(), Mode: 0o644}}))

	notDir := filepath.Join(root, "notdir")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	requireUnsafe(t, "dir at a file", ApplyNode(Step{Dir: &Node{Path: notDir, Owner: self(), Mode: 0o755}}))

	for p, want := range map[string]os.FileMode{victim: 0o600, victimDir: 0o700 | os.ModeDir} {
		if fi, err := os.Lstat(p); err != nil || fi.Mode() != want {
			t.Errorf("%s was changed through a link: %v %v", p, fi.Mode(), err)
		}
	}
}

// An owner that names no account is refused before anything is created.
func TestApplyNodeRefusesAnUnknownOwner(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x")
	if err := ApplyNode(Step{Dir: &Node{Path: p, Owner: "no-such-user-cilockd:no-such-group", Mode: 0o700}}); err == nil {
		t.Fatal("an unknown owner was applied")
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("%s was created for an unknown owner: %v", p, err)
	}
}
