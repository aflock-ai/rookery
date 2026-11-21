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

// jade:ring local

package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// notEnv are CILOCK_ strings in non-test source that are not environment
// variables cilock reads, each with where it is and why it is left out.
var notEnv = map[string]string{
	"CILOCK_TELEMETRY_ENDPOINT_FOR_TEST": "built only with the cilocktelemetrytest tag (internal/telemetry/endpoint_testhook.go)",
	"CILOCK_TESTHOME_ISOLATED":           "set and read by internal/testhome, which only tests import",
}

// envName matches a variable name cilock owns, inside a Go string literal.
var envName = regexp.MustCompile(`"((?:CILOCKD?|JUDGE)_[A-Z0-9_]+)"`)

// TestEnvRegistryCoversEverySource scans the non-test Go source of the cilock
// module and of platformauth for every CILOCK_, CILOCKD_ and JUDGE_ string
// literal, and requires each to be in envRegistry or in notEnv with a reason
// (design CLI-7, §5.2), so a new variable there cannot ship unlisted. The
// attestation and plugins modules are not scanned: the ring cannot declare a
// read of their whole trees (TestRepoScopeManifestSelectsEveryCrossTreeReader
// refuses a rule that broad), so the names they read (CILOCK_DEV_BPF_*,
// CILOCK_FANOTIFY*, CILOCK_HASH_WORKERS, ...) are listed by hand.
func TestEnvRegistryCoversEverySource(t *testing.T) {
	listed := map[string]bool{}
	for _, v := range envRegistry {
		require.False(t, listed[v.Name], "%s listed twice", v.Name)
		listed[v.Name] = true
		require.NotEmpty(t, v.Purpose, v.Name)
	}
	found := map[string]string{}
	for _, root := range []string{"..", filepath.Join("..", "..", "platformauth")} {
		require.NoError(t, filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == "testdata" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(p) //nolint:gosec // G304: walking this repository's own source
			if err != nil {
				return err
			}
			for _, m := range envName.FindAllStringSubmatch(string(b), -1) {
				found[m[1]] = p
			}
			return nil
		}))
	}
	require.Greater(t, len(found), 20, "the scan reached the source")
	var missing []string
	for name, where := range found {
		if !listed[name] && notEnv[name] == "" {
			missing = append(missing, name+" ("+where+")")
		}
	}
	sort.Strings(missing)
	require.Empty(t, missing, "add each to envRegistry (cli/env_registry.go) with what it does, or to notEnv with why it is not one")
	for name := range notEnv {
		require.Contains(t, found, name, "%s is no longer in the source: drop it from notEnv", name)
	}
}

// TestHelpEnvironmentListsTheRegistry: `cilock help environment` prints every
// registered name and its purpose, and the surface fact reads the same list.
func TestHelpEnvironmentListsTheRegistry(t *testing.T) {
	stdout, _, err := executeCmdOutput("help", "environment")
	require.NoError(t, err)
	for _, v := range envRegistry {
		require.Contains(t, stdout, "  "+v.Name+"\n      "+v.Purpose+"\n")
	}
	names := make([]string, 0, len(envRegistry))
	for _, v := range envRegistry {
		names = append(names, v.Name)
	}
	require.Equal(t, names, listedEnv())
}

// attestationTuning are CILOCK_ variables read in the attestation module that
// are deliberately not in envRegistry: registering one changes envListed in
// cli_surface.json, the snapshot formal/cilock-cli proves, so it needs a formal
// regeneration (#19992). Each is named with the one file that reads it and why
// it is an internal tuning or debug switch, not an operator setting. The ring
// cannot declare a read of the attestation tree, so the scan above skips it;
// this list is the hand-kept record, and the test fails when a listed read
// moves or goes, or when a name is registered and so no longer belongs here.
var attestationTuning = map[string]struct{ file, why string }{
	"CILOCK_REGO_MEMORY_BUDGET": {"attestation/policy/regomemory.go", "byte-count override of the live-heap growth a Rego evaluation may use (default 1 GiB); an invalid value is ignored"},
	"CILOCK_PAGEFAULT_INPUT":    {"attestation/policy/lazyview_eval.go", "turns the page-fault input switch on for one process, for measurement until the EvalBackend router decides"},
	"CILOCK_PAGEFAULT_DEBUG":    {"attestation/policy/lazyview_peak.go", "debug trace of the lazy input's peak and phase timings"},
	"CILOCK_COMPILED_REGO":      {"attestation/policy/evalbackend_switch.go", "turns the compiled Rego backend on for one process, for measurement until a rollout decision"},
}

func TestAttestationTuningEnvIsAccountedFor(t *testing.T) {
	listed := map[string]bool{}
	for _, v := range envRegistry {
		listed[v.Name] = true
	}
	files := map[string]bool{}
	for name, a := range attestationTuning {
		files[a.file] = true
		require.NotEmpty(t, a.why, name)
		require.False(t, listed[name], "%s is in envRegistry now: drop it from attestationTuning", name)
		b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(a.file))) //nolint:gosec // G304: this repository's own source
		require.NoError(t, err, name)
		require.Contains(t, string(b), `"`+name+`"`, "%s is no longer read in %s: drop or move it in attestationTuning", name, a.file)
	}
	// And the other way: a CILOCK_ name in one of these files that is neither
	// registered nor listed above is a new unregistered read.
	for file := range files {
		b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(file))) //nolint:gosec // G304: this repository's own source
		require.NoError(t, err, file)
		for _, m := range envName.FindAllStringSubmatch(string(b), -1) {
			_, tuned := attestationTuning[m[1]]
			require.True(t, tuned || listed[m[1]], "%s reads %s: register it, or list it in attestationTuning with why", file, m[1])
		}
	}
}
