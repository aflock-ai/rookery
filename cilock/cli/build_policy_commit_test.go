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
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func buildGitT(t *testing.T, root string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

const twoTargets = `{"targets":[
 {"name":"a","inputs":["a/**"],"command":["true"],"product":"out/a"},
 {"name":"b","inputs":["b/**"],"command":["true"],"product":"out/b"}]}`

// The policy is the committed one: removing a target in the working tree
// before committing does not change what plan asks about the commit
// (Codex, #18161 r2).
func TestLoadBuildReadsThePolicyAtTheCommit(t *testing.T) {
	root := t.TempDir()
	buildGitT(t, root, "init", "-q")
	for p, b := range map[string]string{"a/x": "1", "b/y": "2", defaultTracePolicy: twoTargets} {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	buildGitT(t, root, "add", "-A")
	buildGitT(t, root, "commit", "-q", "-m", "x")
	one := `{"targets":[{"name":"a","inputs":["a/**"],"command":["true"],"product":"out/a"}]}`
	if err := os.WriteFile(filepath.Join(root, defaultTracePolicy), []byte(one), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadBuild(buildOpts{dir: root, policy: defaultTracePolicy})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(c.policy.Targets) + len(c.faults); n != 2 {
		t.Fatalf("the committed policy has 2 targets, loadBuild read %d", n)
	}
}

// Two JSON values in one policy file are refused, never half-read; an
// uncommitted or symlinked policy is refused (Codex, #18161 r2).
func TestLoadBuildRefusesWhatIsNotOneCommittedPolicy(t *testing.T) {
	cases := map[string]func(root string){
		"two values": func(root string) {
			_ = os.MkdirAll(filepath.Join(root, ".cilock"), 0o750)
			_ = os.WriteFile(filepath.Join(root, defaultTracePolicy), []byte(twoTargets+"\n"+twoTargets), 0o600)
		},
		"symlink": func(root string) {
			_ = os.MkdirAll(filepath.Join(root, ".cilock"), 0o750)
			_ = os.Symlink("/dev/zero", filepath.Join(root, defaultTracePolicy))
		},
		"uncommitted": func(root string) {},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			buildGitT(t, root, "init", "-q")
			_ = os.MkdirAll(filepath.Join(root, "a"), 0o750)
			_ = os.WriteFile(filepath.Join(root, "a", "x"), []byte("1"), 0o600)
			setup(root)
			buildGitT(t, root, "add", "-A")
			buildGitT(t, root, "commit", "-q", "-m", "x")
			if name == "uncommitted" {
				_ = os.MkdirAll(filepath.Join(root, ".cilock"), 0o750)
				_ = os.WriteFile(filepath.Join(root, defaultTracePolicy), []byte(twoTargets), 0o600)
			}
			_, err := loadBuild(buildOpts{dir: root, policy: defaultTracePolicy})
			if err == nil {
				t.Fatal("loadBuild accepted it")
			}
			if name == "uncommitted" && !strings.Contains(err.Error(), "not committed") {
				t.Errorf("err = %v", err)
			}
		})
	}
}
