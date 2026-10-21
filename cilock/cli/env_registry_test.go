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
	"CILOCK_LAUNCH_ID":                   "internal/nodeshim, which no binary imports yet (ALPS 2 node lane)",
	"CILOCK_COLLECTION_DIR":              "internal/nodeshim, which no binary imports yet (ALPS 2 node lane)",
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
