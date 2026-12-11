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

	"github.com/aflock-ai/rookery/cilock/internal/auth"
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
// them onto the CILOCK_DEV_BPF_* switch it used to stand for, says nothing
// about them, and `cilock help environment` does not list them.
func TestRetiredEnvIsNotRead(t *testing.T) {
	devNames := []string{"CILOCK_DEV_BPF_OBJECT_PATH", "CILOCK_DEV_BPF_REBUILD", "CILOCK_DEV_BPF_SKIP_PROGRAMS"}
	for _, n := range devNames {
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
	for _, n := range append(devNames, "CILOCK_DIAGNOSE") {
		v, set := os.LookupEnv(n)
		require.False(t, set, "%s=%q was set from a retired name", n, v)
	}
	for _, n := range retiredEnv {
		require.NotContains(t, said, n)
		require.NotContains(t, listedEnv(), n)
	}
}

// TestRetiredSwitchesWarnAndAreListed: a run that sets a retired switch, to
// any value or to none, warns once, naming it and what cilock does now; a run
// that sets none says nothing
// about them; and `cilock help environment` lists each as retired, so the name
// did not vanish (design CLI-10).
func TestRetiredSwitchesWarnAndAreListed(t *testing.T) {
	warnings := func(t *testing.T) []string {
		isolateAgentConfig(t)
		logs := useCaptureLogger(t)
		dir := t.TempDir()
		cmd := RunCmd()
		cmd.SetArgs([]string{"--offline", "--step", "build", "-k", generateTestKey(t, dir), "-d", dir, "--validate-only", "--", "true"})
		_, _, err := inventoryCapture(t, func() error { return cmd.ExecuteContext(t.Context()) })
		require.NoError(t, err)
		return logs.snapshot()
	}
	purpose := map[string]string{}
	for _, v := range envRegistry {
		purpose[v.Name] = v.Purpose
	}
	for _, s := range retiredSwitches {
		require.True(t, strings.HasPrefix(purpose[s.name], "Retired: no effect."), "%s: envRegistry says %q", s.name, purpose[s.name])
	}
	// The list is empty between retirements, so the warning is held on a
	// stand-in switch as well as on every real one.
	listed := retiredSwitches
	retiredSwitches = append(append(retiredSwitches[:0:0], listed...), struct{ name, now string }{"CILOCK_TEST_RETIRED_SWITCH", "nothing reads it"})
	t.Cleanup(func() { retiredSwitches = listed })
	for _, s := range retiredSwitches {
		t.Setenv(s.name, "")
		require.NoError(t, os.Unsetenv(s.name))
	}
	require.NotContains(t, strings.Join(warnings(t), "\n"), "is no longer read")
	for _, s := range retiredSwitches {
		for _, value := range []string{"off", "1", ""} {
			require.NoError(t, os.Setenv(s.name, value))
			want := s.name + " is no longer read: " + s.now
			var got []string
			for _, w := range warnings(t) {
				if strings.Contains(w, "is no longer read") {
					got = append(got, w)
				}
			}
			require.Equal(t, []string{want}, got, "%s=%q", s.name, value)
		}
		require.NoError(t, os.Unsetenv(s.name))
	}
}

// TestRenamedSwitchWarnsAndNamesItsReplacement: a run that sets
// CILOCK_DEV_BPF_REBUILD warns once and names CILOCK_BPF_COMPILE; a run that
// sets only the new name says nothing; and help lists both, the old one as
// deprecated.
func TestRenamedSwitchWarnsAndNamesItsReplacement(t *testing.T) {
	const oldName, newName = "CILOCK_DEV_BPF_REBUILD", "CILOCK_BPF_COMPILE"
	deprecations := func(t *testing.T) []string {
		isolateAgentConfig(t)
		logs := useCaptureLogger(t)
		dir := t.TempDir()
		cmd := RunCmd()
		cmd.SetArgs([]string{"--offline", "--step", "build", "-k", generateTestKey(t, dir), "-d", dir, "--validate-only", "--", "true"})
		_, _, err := inventoryCapture(t, func() error { return cmd.ExecuteContext(t.Context()) })
		require.NoError(t, err)
		var got []string
		for _, w := range logs.snapshot() {
			if strings.Contains(w, oldName) {
				got = append(got, w)
			}
		}
		return got
	}
	for _, n := range []string{oldName, newName} {
		t.Setenv(n, "")
		require.NoError(t, os.Unsetenv(n))
	}
	require.Empty(t, deprecations(t))
	require.NoError(t, os.Setenv(newName, "off"))
	require.Empty(t, deprecations(t), "the supported name is not warned about")
	require.NoError(t, os.Unsetenv(newName))
	require.NoError(t, os.Setenv(oldName, "off"))
	require.Equal(t, []string{oldName + " is deprecated: set " + newName + " instead. The old name is read for one more minor release."}, deprecations(t))

	purpose := map[string]string{}
	for _, v := range envRegistry {
		purpose[v.Name] = v.Purpose
	}
	require.True(t, strings.HasPrefix(purpose[oldName], "Deprecated: "), purpose[oldName])
	require.True(t, strings.HasPrefix(purpose[newName], "Hardening (Linux): "), purpose[newName])
	require.NotContains(t, retiredEnv, newName, "the supported name must not be one that was retired")
}

// TestRetiredSharedSessionFlagWarns: decision 29 deleted the shared-session
// path. A caller that still sets JUDGE_SHARED_SESSION, to any value, is told
// that it is retired, which file credentials are read from, and the command
// that shows the active account; a caller that does not set it hears nothing.
func TestRetiredSharedSessionFlagWarns(t *testing.T) {
	const name = "JUDGE_SHARED_SESSION"
	isolateAgentConfig(t)
	path, err := auth.StorePath()
	require.NoError(t, err)
	warned := func(t *testing.T) []string {
		logs := useCaptureLogger(t)
		warnRetiredSharedSession()
		return logs.snapshot()
	}
	t.Setenv(name, "")
	require.NoError(t, os.Unsetenv(name))
	require.Empty(t, warned(t))
	for _, v := range []string{"1", "true", ""} {
		require.NoError(t, os.Setenv(name, v))
		got := warned(t)
		require.Len(t, got, 1, "%s=%q", name, v)
		require.Contains(t, got[0], name+" is retired; credentials are read from "+path+";")
		require.Contains(t, got[0], "run `cilock whoami` to check the active account")
	}
	require.NoError(t, os.Unsetenv(name))
}

// TestEveryCommandReachesTheRetiredSharedSessionWarning: the root pre-run
// calls the warning once for a command, so taking the call out of preRoot
// fails here.
func TestEveryCommandReachesTheRetiredSharedSessionWarning(t *testing.T) {
	calls := 0
	prev := warnRetiredSharedSessionFn
	warnRetiredSharedSessionFn = func() { calls++ }
	t.Cleanup(func() { warnRetiredSharedSessionFn = prev })
	require.NoError(t, executeCmd("version"))
	require.Equal(t, 1, calls)
	// `cilock whoami`, which the warning names, is a real command.
	whoami, _, err := New().Find([]string{"whoami"})
	require.NoError(t, err)
	require.Equal(t, "whoami", whoami.Name())
}
