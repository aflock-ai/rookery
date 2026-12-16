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

// Package catalogtest is the all-attestors catalog verification harness. It
// blank-imports presets/all (registering every attestor) and walks every
// plugin's testdata/fixtures/, driving each fixture through the testkit SDK and
// asserting its contract. One `go test` here is the CI gate: it proves the
// catalog's claims against recorded (real-run) evidence for every contracted
// attestor at once. Per-plugin fixtures_test.go files cover the same fixtures
// for fast local iteration; this is the aggregate gate.
//
// Hermetic: no real tools, no network — fixtures are committed recordings.
// Fixtures are discovered on disk via presets/all's replace paths to the
// plugin source trees (go:embed can't cross module boundaries, so the harness
// reads the files directly).
package catalogtest

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/testkit"
	agentsessionusage "github.com/aflock-ai/rookery/plugins/attestors/agent-session-usage"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	_ "github.com/aflock-ai/rookery/presets/all" // register every attestor + signer
	"github.com/aflock-ai/rookery/presets/all/internal/notcarried"
)

func TestCatalogContracts(t *testing.T) {
	// rookery/plugins/attestors relative to this package (presets/all/catalogtest).
	root, err := filepath.Abs(filepath.Join("..", "..", "..", "plugins", "attestors"))
	if err != nil {
		t.Fatalf("resolve plugins dir: %v", err)
	}
	fixtureDirs, err := globFixtureDirs(root)
	if err != nil {
		t.Fatalf("glob fixtures: %v", err)
	}

	total := 0
	for _, fdir := range fixtureDirs {
		fxs, err := testkit.LoadFixtures(fdir)
		if err != nil {
			t.Errorf("load fixtures from %s: %v", fdir, err)
			continue
		}
		for _, fx := range fxs {
			total++
			t.Run(fx.Attestor+"/"+fx.Name, func(t *testing.T) {
				skip, err := uncarriedSkip(fx.Attestor, registered, notcarried.Attestors)
				if err != nil {
					t.Fatal(err)
				}
				if skip != "" {
					t.Skip(skip)
				}
				opts := fixtureOptions(t, fx)
				res := testkit.RunAttestorWithFixture(t, fx, opts...)
				res.AssertContract(t, fx)
				// Signed evidence must be reproducible: re-run and assert the
				// predicate is identical (catches nondeterministic output).
				testkit.AssertDeterministic(t, fx, res, opts...)
			})
		}
	}
	// A broken cross-module glob (the ../../../ path or the module layout
	// changing) would otherwise make this whole suite pass by finding nothing.
	// At least the committed proven fixtures (trivy/sbom/sarif) must load, so
	// zero is a hard failure, never a silent skip.
	if total == 0 {
		t.Fatalf("no catalog fixtures found under %s — the fixture glob is broken (expected the committed proven fixtures); a skip here would be a false green", root)
	}
	t.Logf("verified %d catalog fixture(s) across %d attestor(s) with fixtures", total, len(fixtureDirs))
}

// registered reports whether this test binary registered an attestor under
// name, by the same name-then-type lookup testkit uses to build it.
func registered(name string) bool {
	if _, ok := attestation.FactoryByName(name); ok {
		return true
	}
	_, ok := attestation.FactoryByType(name)
	return ok
}

// uncarriedSkip decides a fixture whose attestor may not be registered here.
// A registered attestor runs (""), whether or not presets/all imports it: this
// binary also links cilock, which registers some the preset leaves out. An
// unregistered one is skipped only when presets/all's own exemption list
// (internal/notcarried, the list its import-drift test reads) names it with a
// reason; any other unregistered attestor is an error, so a fixture whose plugin
// the preset forgot to import still fails the gate.
func uncarriedSkip(name string, isRegistered func(string) bool, notCarried map[string]string) (string, error) {
	if isRegistered(name) {
		return "", nil
	}
	if reason := notCarried[name]; reason != "" {
		return fmt.Sprintf("presets/all deliberately does not carry %q, so its fixture cannot run here: %s", name, reason), nil
	}
	return "", fmt.Errorf("attestor %q has a catalog fixture but is not registered by presets/all and is not in internal/notcarried: import its plugin in presets/all/imports.go, or exempt it there with a reason", name)
}

// agentSessionUsageReplay is the setup.env key the agent-session-usage fixture
// records its predicate under.
const agentSessionUsageReplay = "AGENT_SESSION_USAGE_TESTKIT_REPLAY"

// fixtureOptions are the run options fx's attestor needs in this binary.
// agent-session-usage reads its recorded record only in its own package's test
// binary (its fixture_test.go), and a cilock, which registers it here, never
// reads one from the environment; so its fixture's record is filled here
// through NewUsage, held to every check a filled record is, and an absent or
// malformed record fails the fixture.
func fixtureOptions(t *testing.T, fx *testkit.Fixture) []testkit.RunOption {
	t.Helper()
	if fx.Attestor != agentsessionusage.Name {
		return []testkit.RunOption{withReplayedCommandRun}
	}
	var rec agentsessionusage.Attestor
	dec := json.NewDecoder(strings.NewReader(fx.Env[agentSessionUsageReplay]))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		t.Fatalf("the %s fixture's recorded record (%s): %v", fx.Name, agentSessionUsageReplay, err)
	}
	a, err := agentsessionusage.NewUsage(rec)
	if err != nil {
		t.Fatalf("the %s fixture's recorded record: %v", fx.Name, err)
	}
	return []testkit.RunOption{withReplayedCommandRun, testkit.WithAttestor(a)}
}

// withReplayedCommandRun lets a fixture that declares setup.command_run replay
// with the command-run its recorded collection holds (the live gate passes its
// re-run's instead). An attestor that reads the wrapped command's exit status
// (govulncheck: an unknown status is never attested as a completed scan) sees
// the argv and exit code the real run recorded, as it did inside that
// `cilock run`. Fixtures that do not declare it replay with no command-run, as
// before.
var withReplayedCommandRun = testkit.WithCommandRun(func(cr testkit.CommandRun) attestation.Attestor {
	run := commandrun.New(commandrun.WithCommand(cr.Argv))
	run.ExitCode = cr.ExitCode
	return replayedCommandRun{run}
})

// replayedCommandRun is a command-run that already completed in the recorded
// run. Attest does nothing: re-executing the recorded argv (a real govulncheck
// against the network) would break the hermetic replay, and its outcome is
// already in the recording.
type replayedCommandRun struct{ *commandrun.CommandRun }

func (replayedCommandRun) Attest(*attestation.AttestationContext) error { return nil }

// TestReplayedCommandRunCarriesTheExitStatus pins that the replay hands the
// attestor the recorded exit status rather than a stand-in 0: the same
// recorded govulncheck stream, replayed with a command-run that exited 1, is
// refused. Without this, a builder that hard-coded a clean exit would keep the
// canonical row green whatever the recording said.
func TestReplayedCommandRunCarriesTheExitStatus(t *testing.T) {
	// Resolved from pluginsRoot like every other catalogtest read of a plugin
	// tree: presets/all imports the govulncheck plugin, so the ring's module
	// graph selects this package for a change to that plugin's testdata.
	fx, err := testkit.LoadFixture(filepath.Join(pluginsRoot(t), "govulncheck", "testdata", "fixtures", "vuln-found"))
	if err != nil {
		t.Fatalf("load vuln-found: %v", err)
	}
	if fx.CommandRun == nil || fx.CommandRun.ExitCode != 0 {
		t.Fatalf("vuln-found must replay its recorded command-run with exit 0, got %+v", fx.CommandRun)
	}
	failed := *fx
	failed.CommandRun = &testkit.CommandRun{Argv: fx.CommandRun.Argv, ExitCode: 1}
	res := testkit.RunAttestorWithFixture(t, &failed, withReplayedCommandRun)
	if res.RunErr == nil || !strings.Contains(res.RunErr.Error(), "exited with status 1") {
		t.Fatalf("a recorded exit status of 1 must refuse the scan, got error %v", res.RunErr)
	}
}

// TestUncarriedSkipFailsClosed pins the three answers of uncarriedSkip: a
// registered attestor runs even when exempt, an exempt unregistered one skips
// with its reason, and an unregistered one the list does not name fails, as
// does one whose exemption carries no reason.
func TestUncarriedSkipFailsClosed(t *testing.T) {
	reg := map[string]bool{"carried": true, "exempt-but-linked": true}
	isReg := func(n string) bool { return reg[n] }
	exempt := map[string]string{"exempt-but-linked": "x", "left-out": "cilock adds it", "no-reason": ""}

	for _, name := range []string{"carried", "exempt-but-linked"} {
		if skip, err := uncarriedSkip(name, isReg, exempt); skip != "" || err != nil {
			t.Errorf("%s: a registered attestor must run, got skip=%q err=%v", name, skip, err)
		}
	}
	if skip, err := uncarriedSkip("left-out", isReg, exempt); err != nil || !strings.Contains(skip, "cilock adds it") {
		t.Errorf("left-out: an exempt unregistered attestor must skip with its reason, got skip=%q err=%v", skip, err)
	}
	for _, name := range []string{"forgotten", "no-reason", ""} {
		if skip, err := uncarriedSkip(name, isReg, exempt); err == nil || skip != "" {
			t.Errorf("%q: an unregistered attestor with no exemption reason must fail, got skip=%q err=%v", name, skip, err)
		}
	}
}

// TestUncarriedSkipReadsTheLiveRegistry runs the real lookup and the real list:
// an attestor the preset imports runs, and a name nothing registers fails
// closed with the exemption list in force.
func TestUncarriedSkipReadsTheLiveRegistry(t *testing.T) {
	if skip, err := uncarriedSkip("command-run", registered, notcarried.Attestors); skip != "" || err != nil {
		t.Errorf("command-run is imported by presets/all and must run, got skip=%q err=%v", skip, err)
	}
	if _, err := uncarriedSkip("no-such-attestor", registered, notcarried.Attestors); err == nil {
		t.Error("an unregistered attestor outside internal/notcarried must fail the harness")
	}
}
