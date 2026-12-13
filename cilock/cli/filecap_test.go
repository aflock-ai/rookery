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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/filecap"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/spf13/cobra"
)

// The broad grant a careless install would give: everything the tracer could
// want, CAP_DAC_READ_SEARCH included.
var broadGrant = filecap.Mask(filecap.CapBPF, filecap.CapPerfmon, filecap.CapSysAdmin, filecap.CapSysChroot,
	filecap.CapSetpcap, 2 /* CAP_DAC_READ_SEARCH */)

func emptied(t *testing.T, s *filecap.Sim, what string) {
	t.Helper()
	for i, c := range s.Threads() {
		if c != (filecap.Sets{NoNewPrivs: true}) {
			t.Errorf("%s: thread %d still holds %+v", what, i+1, c)
		}
	}
}

// withoutRefusedFileCapEnv unsets, for the test, every variable a traced run
// under file capabilities refuses, and restores it after. The kernel-matrix
// guests export COMMANDRUN_TEST_TRACING_HOST, which EnforceFileCaps correctly
// refuses, so a test of a traced start must model a user whose environment
// cannot carry it. os.Unsetenv, not t.Setenv(""): a present but empty
// variable is still refused.
func withoutRefusedFileCapEnv(t *testing.T) {
	t.Helper()
	for n, rule := range commandrun.FileCapEnv {
		if !rule.Refused {
			continue
		}
		v, ok := os.LookupEnv(n)
		if !ok {
			continue
		}
		if err := os.Unsetenv(n); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Setenv(n, v) })
	}
}

// Every command but a traced run, with the path flags an attacker would use,
// starts with nothing: the drop happens in main, before Cobra parses a flag
// or any command reads a path. Each command of the tree is tried, so a new
// one is covered without being listed.
func TestEveryCommandButATracedRunDropsAtStart(t *testing.T) {
	var paths [][]string
	var walk func(c *cobra.Command, prefix []string)
	walk = func(c *cobra.Command, prefix []string) {
		for _, sub := range c.Commands() {
			p := append(append([]string{}, prefix...), sub.Name())
			paths = append(paths, p)
			walk(sub, p)
		}
	}
	walk(New(), nil)
	if len(paths) < 60 {
		t.Fatalf("walked only %d commands", len(paths))
	}
	attacks := [][]string{
		{"-f", "/etc/shadow"}, {"--infile", "/etc/shadow", "--outfile", "/root/x"},
		{"--config", "/root/.cilock.yaml"}, {"--trace"}, {"-r"},
	}
	for _, p := range paths {
		for _, a := range attacks {
			argv := append(append([]string{"cilock"}, p...), a...)
			if p[0] == "run" && (a[0] == "--trace" || a[0] == "-r") {
				continue // the traced run, below
			}
			s, restore := filecap.Simulate(broadGrant, false, 3)
			if err := EnforceFileCaps(argv); err != nil {
				t.Errorf("%v: %v", argv, err)
			}
			emptied(t, s, strings.Join(argv, " "))
			restore()
		}
	}
}

func TestTracedRunArgvShapes(t *testing.T) {
	traced := [][]string{
		{"cilock", "run", "--trace", "--", "go", "build"},
		{"cilock", "run", "--step", "s", "-r", "--", "make"},
		{"cilock", "run", "--trace=true", "--", "make"},
	}
	untraced := [][]string{
		{"cilock", "run", "--", "make", "--trace"},
		{"cilock", "--config", "c.yaml", "run", "--trace", "--", "make"},
		{"cilock", "run", "-rd", ".", "--", "make"},
		{"cilock", "run", "--trace=false", "--", "make"},
		{"cilock", "sign", "--trace"},
		{"cilock", "policy", "prove", "--trace"},
		{filepath.Join("/usr/libexec/git-core", "git-remote-pushgate"), "run", "--trace"},
		{"cilock"},
	}
	for _, a := range traced {
		if !isTracedRunArgv(a) {
			t.Errorf("%v reads as untraced", a)
		}
	}
	for _, a := range untraced {
		if isTracedRunArgv(a) {
			t.Errorf("%v reads as traced", a)
		}
	}
}

// A traced run keeps its permitted set for the setup and nothing effective.
func TestTracedRunParksAtStart(t *testing.T) {
	withoutRefusedFileCapEnv(t)
	s, restore := filecap.Simulate(broadGrant, false, 3)
	defer restore()
	if err := EnforceFileCaps([]string{"cilock", "run", "--trace", "--", "true"}); err != nil {
		t.Fatal(err)
	}
	for i, c := range s.Threads() {
		if c.Permitted != broadGrant || c.Effective != 0 || c.Inheritable != 0 || c.Ambient != 0 {
			t.Errorf("thread %d after the start of a traced run: %+v", i+1, c)
		}
	}
}

// A traced run cannot start from =ep: every thread began with the grant
// effective and nothing reaches another thread to clear it.
func TestTracedRunRefusesAnEffectiveStart(t *testing.T) {
	withoutRefusedFileCapEnv(t)
	_, restore := filecap.Simulate(broadGrant, true, 3)
	defer restore()
	err := EnforceFileCaps([]string{"cilock", "run", "--trace", "--", "true"})
	if err == nil || FileCapExitCode(err) != 70 || !strings.Contains(err.Error(), "=p") {
		t.Fatalf("traced start under =ep: %v (exit %d), want 70 naming =p", err, FileCapExitCode(err))
	}
}

// Every command but a traced run runs itself again from a thread that holds
// nothing, with the same argv.
func TestUntracedStartRunsItselfAgain(t *testing.T) {
	s, restore := filecap.Simulate(broadGrant, false, 3)
	defer restore()
	argv := []string{"cilock", "version"}
	if err := EnforceFileCaps(argv); err != nil {
		t.Fatal(err)
	}
	if len(s.Execs) != 1 || strings.Join(s.Execs[0], " ") != "cilock version" {
		t.Fatalf("execs %v, want one of %v", s.Execs, argv)
	}
}

// Each knob that picks what eBPF loads stops a traced run at start, with
// exit 64 and its name; the drop then never keeps anything.
func TestTracedRunRefusesLoadKnobsAtStart(t *testing.T) {
	withoutRefusedFileCapEnv(t)
	for _, kv := range [][2]string{
		{"CILOCK_DEV_BPF_OBJECT_PATH", "/tmp/evil.bpf.o"},
		{"CILOCK_DEV_BPF_SKIP_PROGRAMS", "fentry_security_file_open"},
		{"CILOCK_OPEN_CAPTURE", "off"},
		{"CILOCK_DIAGNOSE", "1"},
		{"CILOCK_EBPF_EVENTS_RINGBUF_BYTES", "4096"},
		{"CILOCK_DEV_BPF_REBUILD", "on"},
		{"CILOCK_DEV_BPF_REBUILD", "off"},
		{"CILOCK_TRACE_MODE", "ebpf-object"},
	} {
		t.Run(kv[0], func(t *testing.T) {
			t.Setenv(kv[0], kv[1])
			_, restore := filecap.Simulate(broadGrant, false, 2)
			defer restore()
			err := EnforceFileCaps([]string{"cilock", "run", "--trace", "--", "true"})
			if kv[0] == "CILOCK_DEV_BPF_REBUILD" && (err == nil || !strings.Contains(err.Error(), "CILOCK_BPF_COMPILE")) {
				t.Fatalf("retired switch refusal must name CILOCK_BPF_COMPILE: %v", err)
			}
			if err == nil || !strings.Contains(err.Error(), kv[0]) || FileCapExitCode(err) != 64 {
				t.Fatalf("%s=%s: %v (exit %d), want a refusal naming it with exit 64", kv[0], kv[1], err, FileCapExitCode(err))
			}
		})
	}
}

func TestSetuidStartExits70(t *testing.T) {
	s, restore := filecap.Simulate(broadGrant, true, 1)
	defer restore()
	s.Setuid = true
	err := EnforceFileCaps([]string{"cilock", "version"})
	if err == nil || FileCapExitCode(err) != 70 {
		t.Fatalf("setuid start: %v (exit %d)", err, FileCapExitCode(err))
	}
}

// A -r that turned out to be another flag's value: cilock run drops once its
// flags are parsed and --trace is false.
func TestUntracedRunDropsAfterParsing(t *testing.T) {
	withoutRefusedFileCapEnv(t)
	s, restore := filecap.Simulate(broadGrant, false, 2)
	defer restore()
	if err := EnforceFileCaps([]string{"cilock", "run", "--step", "-r", "--", "true"}); err != nil {
		t.Fatal(err)
	}
	if err := dropFileCapsUnlessTraced(false); err != nil {
		t.Fatal(err)
	}
	emptied(t, s, "untraced run after parsing")
}

// Every other command refuses =ep too, before any exec: the kernel would
// refuse the re-exec of a file with the effective bit (EPERM), which no user
// can read as "install =p".
func TestUntracedEffectiveStartExits70(t *testing.T) {
	s, restore := filecap.Simulate(broadGrant, true, 3)
	defer restore()
	err := EnforceFileCaps([]string{"cilock", "version"})
	if err == nil || FileCapExitCode(err) != 70 || !strings.Contains(err.Error(), "=p") {
		t.Fatalf("untraced start under =ep: %v (exit %d), want 70 naming =p", err, FileCapExitCode(err))
	}
	if len(s.Execs) != 0 {
		t.Fatalf("exec'd under =ep: %v", s.Execs)
	}
}
