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

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/invopop/jsonschema"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
)

const remoteWS = "6f1c2c1e-1d7b-4a43-9a52-0f6f0d1e2a10"

// A --remote run names a workspace id and a legal step and wraps no
// command; anything else is a usage error (exit 64) before any platform call.
func TestRemoteArgsAreRefusedAsUsage(t *testing.T) {
	cases := map[string]struct {
		remote, step string
		changed      bool
		offline      bool
		args         []string
		ok           bool
	}{
		"a step on a workspace": {remoteWS, "test", true, false, nil, true},
		"not remote":            {"", "", false, false, []string{"go", "test"}, true},
		"not remote, offline":   {"", "", false, true, []string{"go", "test"}, true},
		"an empty --remote":     {"", "test", true, false, []string{"go", "test"}, false},
		"offline":               {remoteWS, "test", true, true, nil, false},
		"a workspace name":      {"my-box", "test", true, false, nil, false},
		"a wrapped command":     {remoteWS, "test", true, false, []string{"go", "test", "./..."}, false},
		"no step":               {remoteWS, "", true, false, nil, false},
		"an illegal step":       {remoteWS, "Test Step", true, false, nil, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			err := checkRemoteArgs(&options.RunOptions{Remote: c.remote, StepName: c.step}, c.changed, c.offline, c.args)
			if c.ok != (err == nil) {
				t.Fatalf("got %v", err)
			}
			if err != nil && exitCodeFor(err) != exitUsage {
				t.Fatalf("exit %d, want %d", exitCodeFor(err), exitUsage)
			}
		})
	}
}

// `cilock run --remote= --step test -- <cmd>`, as a CI wrapper writes it when
// its workspace variable is empty, exits 64 and never starts the command.
func TestEmptyRemoteNeverRunsTheCommandLocally(t *testing.T) {
	t.Setenv(experimentalComputeEnv, "1")
	marker := filepath.Join(t.TempDir(), "ran")
	cmd := RunCmd()
	cmd.SetArgs([]string{"--remote=", "--step", "test", "--", "touch", marker})
	err := cmd.Execute()
	if exitCodeFor(err) != exitUsage {
		t.Fatalf("exit %d (%v), want %d", exitCodeFor(err), err, exitUsage)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatal("the wrapped command ran on this machine")
	}
}

// An attestor that reads the step's outputs would sign this machine's stale
// copy beside the remote result, so a --remote run refuses it.
func TestRemoteRefusesOutputAttestors(t *testing.T) {
	ro := options.RunOptions{Remote: remoteWS}
	out := fakeRunTypeAttestor{attestation.PostProductRunType}
	if err := refuseRemoteOutputAttestors(ro, []attestation.Attestor{out}); exitCodeFor(err) != exitUsage {
		t.Fatalf("got %v", err)
	}
	if err := refuseRemoteOutputAttestors(ro, []attestation.Attestor{commandrun.New()}); err != nil {
		t.Fatalf("an execute attestor was refused: %v", err)
	}
	if err := refuseRemoteOutputAttestors(options.RunOptions{}, []attestation.Attestor{out}); err != nil {
		t.Fatalf("a local run was refused: %v", err)
	}
}

type fakeRunTypeAttestor struct{ rt attestation.RunType }

func (f fakeRunTypeAttestor) Name() string                 { return "fake-output" }
func (f fakeRunTypeAttestor) Type() string                 { return "https://example.com/fake" }
func (f fakeRunTypeAttestor) RunType() attestation.RunType { return f.rt }
func (f fakeRunTypeAttestor) Attest(*attestation.AttestationContext) error {
	return nil
}
func (f fakeRunTypeAttestor) Schema() *jsonschema.Schema { return nil }

// Inside a launched box --remote is refused, so the box receipt is never a
// subject of a collection whose step ran elsewhere.
func TestRemoteIsRefusedInsideALaunch(t *testing.T) {
	if err := refuseRemoteInLaunch(true); exitCodeFor(err) != exitUsage {
		t.Fatalf("got %v", err)
	}
	if err := refuseRemoteInLaunch(false); err != nil {
		t.Fatal(err)
	}
}

// Without CILOCK_EXPERIMENTAL_COMPUTE=1 there is no --remote: the platform
// refuses every CLI credential for a grant, so the default build offers no
// run that cannot succeed, and the command never starts.
func TestRemoteIsOnlyOfferedExperimentally(t *testing.T) {
	t.Setenv(experimentalComputeEnv, "")
	marker := filepath.Join(t.TempDir(), "ran")
	cmd := RunCmd()
	if cmd.Flags().Lookup(flagRemote) != nil {
		t.Fatal("--remote is offered without the experimental switch")
	}
	cmd.SetArgs([]string{"--remote", remoteWS, "--step", "test", "--", "touch", marker})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "unknown flag: --remote") {
		t.Fatalf("got %v, want unknown flag --remote", err)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatal("the wrapped command ran")
	}
}
