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

//go:build linux

package ebpf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// plantCompilers puts a clang, a bpftool and a sudo on PATH, alone, each of
// which only records that it ran. It returns the directory the records go to.
func plantCompilers(t *testing.T) string {
	t.Helper()
	bin, ran := t.TempDir(), t.TempDir()
	for _, tool := range []string{"clang", "bpftool", "sudo"} {
		script := "#!/bin/sh\n: > '" + filepath.Join(ran, tool) + "'\n"
		if err := os.WriteFile(filepath.Join(bin, tool), []byte(script), 0o755); err != nil { //nolint:gosec // a test's fake tool must be executable
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	return ran
}

func toolsRun(t *testing.T, ran string) []string {
	t.Helper()
	entries, err := os.ReadDir(ran)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func unsetCompileSwitch(t *testing.T) {
	t.Helper()
	for _, n := range []string{EnvVarBPFCompile, EnvVarDevBPFRebuild} {
		t.Setenv(n, "")
		if err := os.Unsetenv(n); err != nil {
			t.Fatal(err)
		}
	}
}

// A root or sudo tracer is one for which RebuildAllowed holds (only file
// capabilities turn it off). For that tracer CILOCK_BPF_COMPILE=off is what
// keeps a failed load from running the clang, bpftool and sudo found on PATH:
// with the switch off none of the planted tools runs, and with it unset the
// same call runs them, so the first half is not passing for another reason.
func TestBPFCompileOffRunsNothingFromPATH(t *testing.T) {
	if !RebuildAllowed() {
		t.Fatal("RebuildAllowed is false in the ebpf package's own tests; this test models a root tracer")
	}
	t.Run("control: unset, the rebuild runs the tools on PATH", func(t *testing.T) {
		unsetCompileSwitch(t)
		ran := plantCompilers(t)
		_, _ = rebuildBPFAgainstHostKernel() // the planted clang writes no object, so this fails; what ran is the point
		got := strings.Join(toolsRun(t, ran), ",")
		if !strings.Contains(got, "clang") {
			t.Fatalf("the rebuild ran %q from PATH, want clang among them: the control does not reach the compiler", got)
		}
	})
	for _, tc := range []struct{ name, value string }{
		{EnvVarBPFCompile, "off"},
		{EnvVarBPFCompile, "OFF"},
		{EnvVarBPFCompile, "0"},
		{EnvVarBPFCompile, "false"},
		{EnvVarBPFCompile, "no"},
		{EnvVarBPFCompile, "offf"}, // a mistyped value never compiles
		{EnvVarDevBPFRebuild, "off"},
	} {
		t.Run(tc.name+"="+tc.value, func(t *testing.T) {
			unsetCompileSwitch(t)
			ran := plantCompilers(t)
			t.Setenv(tc.name, tc.value)
			obj, err := rebuildBPFAgainstHostKernel()
			if err == nil || obj != nil || !strings.Contains(err.Error(), tc.name) {
				t.Fatalf("rebuild = %d bytes, %v; want a refusal naming %s", len(obj), err, tc.name)
			}
			if got := toolsRun(t, ran); len(got) != 0 {
				t.Fatalf("with %s=%s the rebuild ran %v from PATH", tc.name, tc.value, got)
			}
		})
	}
}

// The values that leave the rebuild allowed, and the order of the two names.
func TestCompileSwitchValues(t *testing.T) {
	env := func(kv map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) { v, ok := kv[k]; return v, ok }
	}
	for _, tc := range []struct {
		env map[string]string
		off bool
		by  string
	}{
		{nil, false, ""},
		{map[string]string{EnvVarBPFCompile: ""}, false, ""},
		{map[string]string{EnvVarBPFCompile: "on"}, false, ""},
		{map[string]string{EnvVarBPFCompile: " On "}, false, ""},
		{map[string]string{EnvVarBPFCompile: "1"}, false, ""},
		{map[string]string{EnvVarBPFCompile: "true"}, false, ""},
		{map[string]string{EnvVarBPFCompile: "off"}, true, EnvVarBPFCompile},
		{map[string]string{EnvVarBPFCompile: "auto"}, true, EnvVarBPFCompile},
		{map[string]string{EnvVarDevBPFRebuild: "off"}, true, EnvVarDevBPFRebuild},
		{map[string]string{EnvVarDevBPFRebuild: "on"}, false, ""},
		// The old name reads as it always did: only the literal "off".
		{map[string]string{EnvVarDevBPFRebuild: "auto"}, false, ""},
		{map[string]string{EnvVarDevBPFRebuild: "OFF"}, false, ""},
		{map[string]string{EnvVarDevBPFRebuild: "0"}, false, ""},
		// The supported name wins in both directions.
		{map[string]string{EnvVarBPFCompile: "off", EnvVarDevBPFRebuild: "on"}, true, EnvVarBPFCompile},
		{map[string]string{EnvVarBPFCompile: "on", EnvVarDevBPFRebuild: "off"}, false, ""},
	} {
		off, by := compileSwitchedOff(env(tc.env))
		if off != tc.off || by != tc.by {
			t.Errorf("%v: off=%v by=%q, want off=%v by=%q", tc.env, off, by, tc.off, tc.by)
		}
	}
}
