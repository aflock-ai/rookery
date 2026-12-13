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
	"slices"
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

// detectionCodes are the warning codes attestation/detection/codes.go emits:
// CILOCK_ strings, not variables anything reads. They are exempt in that file
// only, so the same name read as a variable anywhere else must be registered.
const detectionCodesFile = "attestation/detection/codes.go"

var detectionCodes = []string{
	"CILOCK_BINARY_UNKNOWN_DIGEST",
	"CILOCK_CAPTURE_INCOMPLETE",
	"CILOCK_DETECTION_DRIFT",
	"CILOCK_MUTATION_CONFLICT",
	"CILOCK_NO_ATTESTORS_FIRED",
	"CILOCK_PROBE_TIMEOUT",
	"CILOCK_SCHEMA_UNSUPPORTED",
	"CILOCK_UNDETECTED_TOOL_INVOCATION",
}

// readInAttestation are the registered names the attestation module reads
// (#19992). Each must still be found by the scan, so moving one is free but
// dropping the last read fails here instead of leaving stale help.
var readInAttestation = []string{
	"CILOCK_COMPILED_REGO",
	"CILOCK_PAGEFAULT_DEBUG",
	"CILOCK_PAGEFAULT_INPUT",
	"CILOCK_REGO_MEMORY_BUDGET",
}

// envName matches a variable name cilock owns, inside a Go string literal.
var envName = regexp.MustCompile(`"((?:CILOCKD?|JUDGE)_[A-Z0-9_]+)"`)

// TestEnvRegistryCoversEverySource scans the non-test Go source of the cilock
// module, platformauth and the attestation module for every CILOCK_, CILOCKD_
// and JUDGE_ string literal, and requires each to be in envRegistry or in
// notEnv with a reason (design CLI-7, §5.2), so a new variable there cannot
// ship unlisted (#19992: CILOCK_REGO_MEMORY_BUDGET and the page-fault switches
// were read in attestation and missing). The plugins module is not scanned;
// the names it reads (CILOCK_DEV_BPF_*, CILOCK_FANOTIFY*, CILOCK_HASH_WORKERS,
// ...) are listed by hand.
func TestEnvRegistryCoversEverySource(t *testing.T) {
	listed := map[string]bool{}
	for _, v := range envRegistry {
		require.False(t, listed[v.Name], "%s listed twice", v.Name)
		listed[v.Name] = true
		require.NotEmpty(t, v.Purpose, v.Name)
	}
	found := map[string]string{}
	codes := map[string]bool{}
	for _, root := range []string{"..", filepath.Join("..", "..", "platformauth"), filepath.Join("..", "..", "attestation")} {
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
			inCodes := strings.HasSuffix(filepath.ToSlash(p), "/"+detectionCodesFile)
			for _, m := range envName.FindAllStringSubmatch(string(b), -1) {
				if inCodes && slices.Contains(detectionCodes, m[1]) {
					codes[m[1]] = true
					continue
				}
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
	for _, name := range detectionCodes {
		require.True(t, codes[name], "%s is no longer in %s: drop it from detectionCodes", name, detectionCodesFile)
	}
	for _, name := range readInAttestation {
		require.True(t, listed[name], "%s: register it, or drop it from readInAttestation", name)
		require.Contains(t, found, name, "%s is no longer read in the attestation module: drop it from envRegistry and readInAttestation", name)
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

// retiredEnv are names cilock read once and reads no longer: two logging
// switches --diagnose replaced, and three aliases of CILOCK_DEV_BPF_* names.
// Each warned from 2026-05 through v4.10.0 before it went (design CLI-10).
var retiredEnv = []string{
	"CILOCK_BPF_DIAGNOSE",
	"CILOCK_BPF_OBJECT_PATH",
	"CILOCK_BPF_REBUILD",
	"CILOCK_BPF_SKIP_PROGRAMS",
	"CILOCK_EBPF_DEBUG",
}

// TestRetiredEnvIsNotRead: a run with every retired name set copies none of
// them onto the BPF switch it used to stand for, says nothing
// about them, and `cilock help environment` does not list them.
func TestRetiredEnvIsNotRead(t *testing.T) {
	bpfNames := []string{"CILOCK_DEV_BPF_OBJECT_PATH", "CILOCK_DEV_BPF_REBUILD", "CILOCK_BPF_COMPILE", "CILOCK_DEV_BPF_SKIP_PROGRAMS"}
	for _, n := range bpfNames {
		t.Setenv(n, "")
		require.NoError(t, os.Unsetenv(n))
	}
	for _, n := range retiredEnv {
		t.Setenv(n, "off")
	}
	t.Setenv("CILOCK_DIAGNOSE", "")
	require.NoError(t, os.Unsetenv("CILOCK_DIAGNOSE"))
	isolateAgentConfig(t)
	logs := useCaptureLogger(t)
	dir := t.TempDir()
	cmd := RunCmd()
	cmd.SetArgs([]string{"--offline", "--step", "build", "-k", generateTestKey(t, dir), "-d", dir, "--validate-only", "--", "true"})
	stdout, stderr, err := inventoryCapture(t, func() error { return cmd.ExecuteContext(t.Context()) })
	require.NoError(t, err)
	said := string(stdout) + stderr + strings.Join(logs.snapshot(), "\n")
	for _, n := range append(bpfNames, "CILOCK_DIAGNOSE") {
		v, set := os.LookupEnv(n)
		require.False(t, set, "%s=%q was set from a retired name", n, v)
	}
	for _, n := range retiredEnv {
		require.NotContains(t, said, n)
		require.NotContains(t, listedEnv(), n)
	}
}

// A caller using the old name to forbid a rebuild must never get a run
// with compilation enabled, even when the new name is also present.
func TestRetiredSwitchesRefusedAndListed(t *testing.T) {
	const oldName, newName = "CILOCK_DEV_BPF_REBUILD", "CILOCK_BPF_COMPILE"
	isolateAgentConfig(t)
	dir := t.TempDir()
	key := generateTestKey(t, dir)
	run := func() error {
		cmd := RunCmd()
		cmd.SetArgs([]string{"--offline", "--step", "build", "-k", key, "-d", dir, "--validate-only", "--", "true"})
		_, _, err := inventoryCapture(t, func() error { return cmd.ExecuteContext(t.Context()) })
		return err
	}
	purpose := map[string]string{}
	for _, v := range envRegistry {
		purpose[v.Name] = v.Purpose
	}
	require.True(t, strings.HasPrefix(purpose[newName], "Hardening (Linux): "), purpose[newName])
	require.NotContains(t, retiredEnv, newName)
	require.Contains(t, purpose[oldName], newName)
	for _, s := range retiredSwitches {
		require.True(t, strings.HasPrefix(purpose[s.name], "Retired: "), purpose[s.name])
		t.Setenv(s.name, "")
		require.NoError(t, os.Unsetenv(s.name))
	}
	t.Setenv(newName, "")
	require.NoError(t, os.Unsetenv(newName))
	logs := useCaptureLogger(t)
	require.NoError(t, run())
	require.NotContains(t, strings.Join(logs.snapshot(), "\n"), oldName)
	for _, s := range retiredSwitches {
		for _, value := range []string{"off", "on", "1", ""} {
			t.Setenv(s.name, value)
			require.EqualError(t, run(), s.name+" is retired: "+s.now, "%s=%q", s.name, value)
		}
		require.NoError(t, os.Unsetenv(s.name))
	}
	t.Setenv(newName, "off")
	require.NoError(t, run())
	require.NotContains(t, strings.Join(logs.snapshot(), "\n"), oldName)
	t.Setenv(newName, "on")
	t.Setenv(oldName, "off")
	require.ErrorContains(t, run(), oldName+" is retired: set "+newName+" instead")
}

func TestWhoamiCommandIsRegistered(t *testing.T) {
	whoami, _, err := New().Find([]string{"whoami"})
	require.NoError(t, err)
	require.Equal(t, "whoami", whoami.Name())
}
