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

package catalogtest

import (
	"path/filepath"
	"sort"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/testkit"
)

// TestEveryAttestorReadsTheWorkingDirNotTheProcessCwd (#13101) walks the
// attestor registry and replays every fixture that materializes a working
// directory with the process cwd set to a different, empty directory. That is
// `cilock run -d <dir>`: cilock never chdirs into <dir>, so an attestor that
// opens a relative product key, search path or input flag against the process
// cwd reads nothing (or another tree) and its contract fails here, while the
// default replay, which chdirs into the working dir, stays green and hides it.
func TestEveryAttestorReadsTheWorkingDirNotTheProcessCwd(t *testing.T) {
	root := pluginsRoot(t)
	dirs, err := filepath.Glob(filepath.Join(root, "*", "testdata", "fixtures"))
	if err != nil {
		t.Fatalf("glob fixtures: %v", err)
	}
	byAttestor := map[string][]*testkit.Fixture{}
	for _, dir := range dirs {
		fxs, err := testkit.LoadFixtures(dir)
		if err != nil {
			t.Fatalf("load fixtures from %s: %v", dir, err)
		}
		for _, fx := range fxs {
			if readsAWorkingDir(fx) {
				byAttestor[fx.Attestor] = append(byAttestor[fx.Attestor], fx)
			}
		}
	}

	var covered, uncovered []string
	for _, entry := range attestation.RegistrationEntries() {
		fxs := byAttestor[entry.Name]
		if len(fxs) == 0 {
			uncovered = append(uncovered, entry.Name)
			continue
		}
		covered = append(covered, entry.Name)
		for _, fx := range fxs {
			t.Run(fx.Attestor+"/"+fx.Name, func(t *testing.T) {
				res := testkit.RunAttestorWithFixture(t, fx, withReplayedCommandRun, testkit.WithProcessCwdApart())
				res.AssertContract(t, fx)
			})
		}
	}
	// A registry or glob that went empty would pass by checking nothing.
	if len(covered) == 0 {
		t.Fatalf("no registered attestor has a working-dir fixture under %s; the sweep checked nothing", root)
	}
	sort.Strings(uncovered)
	t.Logf("checked %d attestors with working-dir fixtures; no such fixture (not checked here): %v", len(covered), uncovered)
}

// readsAWorkingDir reports whether a fixture's replay materializes a working
// directory the attestor must read: product mode always does, workdir mode
// and env mode only when the fixture names files for it.
func readsAWorkingDir(fx *testkit.Fixture) bool {
	switch fx.Mode {
	case testkit.ModeProduct:
		return true
	case testkit.ModeWorkdir, testkit.ModeEnv:
		return len(fx.Workdir) > 0 || fx.InputPath != ""
	}
	return false
}
