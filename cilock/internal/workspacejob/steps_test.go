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

package workspacejob

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeNix answers the nix calls a Job makes and records them.
type fakeNix struct {
	steps string // stdout of `nix eval`
	out   string // stdout of `nix build`
	info  string // stdout of `nix path-info`
	fail  string // a subcommand that fails
	calls [][]string
}

func (f *fakeNix) exec(_ context.Context, _, _ string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, args)
	for _, a := range args {
		switch a {
		case "eval", "build", "path-info":
			if f.fail == a {
				return nil, errors.New("nix " + a + " failed")
			}
			switch a {
			case "eval":
				return []byte(f.steps), nil
			case "build":
				return []byte(f.out), nil
			default:
				return []byte(f.info), nil
			}
		}
	}
	return nil, errors.New("unexpected nix call")
}

// repoWithFlake makes a checkout with .cilock/flake.nix and flake.lock.
func repoWithFlake(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".cilock"), 0o750); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"flake.nix", "flake.lock"} {
		if err := os.WriteFile(filepath.Join(dir, ".cilock", f), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func newJob(f *fakeNix) *Job {
	return &Job{Nix: "nix", System: "x86_64-linux", Exec: f.exec, StoreDir: "/nix/store", Home: "/nonexistent-home"}
}

func TestStepReadsArgvFromTheFlake(t *testing.T) {
	f := &fakeNix{steps: `{"test":["go","test","./..."],"lint":["golangci-lint","run"]}`}
	got, err := newJob(f).Step(context.Background(), repoWithFlake(t), strings.Repeat("a", 40), "test")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, " ") != "go test ./..." {
		t.Fatalf("argv = %q", got)
	}
	joined := strings.Join(f.calls[0], " ")
	for _, want := range []string{"--no-update-lock-file", "--no-write-lock-file", "allow-import-from-derivation false", "accept-flake-config false", "--json", "#cilock.steps"} {
		if !strings.Contains(joined, want) {
			t.Errorf("eval call %q lacks %q", joined, want)
		}
	}
}

func TestStepRefusals(t *testing.T) {
	sha := strings.Repeat("b", 40)
	cases := []struct {
		name  string
		steps string
		step  string
		setup func(t *testing.T, dir string)
		fail  string
	}{
		{name: "step not in the flake", steps: `{"test":["go","test"]}`, step: "deploy"},
		{name: "empty argv", steps: `{"test":[]}`, step: "test"},
		{name: "argv element is a number", steps: `{"test":["go",1]}`, step: "test"},
		{name: "argv is a string, not a list", steps: `{"test":"go test"}`, step: "test"},
		{name: "empty program", steps: `{"test":[""]}`, step: "test"},
		{name: "null argument", steps: `{"test":["go",null]}`, step: "test"},
		{name: "null program", steps: `{"test":[null]}`, step: "test"},
		{name: "null argv", steps: `{"test":null}`, step: "test"},
		{name: "NUL in an argument", steps: `{"test":["go","a\u0000b"]}`, step: "test"},
		{name: "steps is not an object", steps: `["go"]`, step: "test"},
		{name: "trailing data after the object", steps: `{"test":["go"]} {}`, step: "test"},
		{name: "illegal step name", steps: `{"test":["go"]}`, step: "../test"},
		{name: "nix fails", steps: `{}`, step: "test", fail: "eval"},
		{name: "argv too long", steps: `{"test":[` + strings.Repeat(`"x",`, 300) + `"x"]}`, step: "test"},
		{name: "argument too large", steps: `{"test":["` + strings.Repeat("x", 5000) + `"]}`, step: "test"},
		{name: "no flake", steps: `{"test":["go"]}`, step: "test", setup: func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, ".cilock", "flake.nix")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "no lock", steps: `{"test":["go"]}`, step: "test", setup: func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, ".cilock", "flake.lock")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "flake is a symlink", steps: `{"test":["go"]}`, step: "test", setup: func(t *testing.T, dir string) {
			p := filepath.Join(dir, ".cilock", "flake.nix")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/etc/passwd", p); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "an imported file is a symlink", steps: `{"test":["go"]}`, step: "test", setup: func(t *testing.T, dir string) {
			if err := os.Symlink("/etc/passwd", filepath.Join(dir, ".cilock", "steps.nix")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: ".cilock is a symlink", steps: `{"test":["go"]}`, step: "test", setup: func(t *testing.T, dir string) {
			if err := os.Rename(filepath.Join(dir, ".cilock"), filepath.Join(dir, "real")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("real", filepath.Join(dir, ".cilock")); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeNix{steps: c.steps, fail: c.fail}
			dir := repoWithFlake(t)
			if c.setup != nil {
				c.setup(t, dir)
			}
			argv, err := newJob(f).Step(context.Background(), dir, sha, c.step)
			if err == nil {
				t.Fatalf("got argv %q, want a refusal", argv)
			}
			if c.setup != nil && len(f.calls) != 0 {
				t.Errorf("nix ran on a tree that failed the file checks: %v", f.calls)
			}
		})
	}
}

// Shell-looking argv is data: the node execs it directly, never through a shell.
func TestStepArgvIsDataNotShell(t *testing.T) {
	f := &fakeNix{steps: `{"test":["sh","-c","echo hi; echo bye"]}`}
	got, err := newJob(f).Step(context.Background(), repoWithFlake(t), strings.Repeat("c", 40), "test")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(got)
	if string(b) != `["sh","-c","echo hi; echo bye"]` {
		t.Fatalf("argv changed: %s", b)
	}
}
