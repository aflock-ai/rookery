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

// jade:ring local

package nodeinstall

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/stretchr/testify/require"
)

// The probe argv is spelled out here, not taken from doctor.go, so a probe that drifts to a
// name the rule never sees fails this file instead of following it.
const (
	asCilockd     = "runuser -u cilockd -- "
	probeAgent    = "cilock-agent@cilockd.service"
	probeStop     = asCilockd + "systemctl --no-ask-password stop -- " + probeAgent
	transitRun    = asCilockd + "systemd-run --no-ask-password --quiet --wait --collect "
	probeTransit  = transitRun + "--unit=" + probeAgent + " -p User=root /bin/true"
	probeUnnamed  = transitRun + "-p User=root /bin/true"
	polkitPrompt  = "Interactive authentication required."
	transientFail = "Failed to start transient service unit: "
	unitsAction   = "org.freedesktop.systemd1.manage-units"
	filesAction   = "org.freedesktop.systemd1.manage-unit-files"
)

// grant stands in for whatever rules polkit loaded: may cilockd take action on unit with verb?
// systemd passes no unit or verb for the unit-files action.
type grant func(action, unit, verb string) bool

// shippedRule reads the unit pattern and verbs out of PolkitRule, so the model below is the
// rule this cilock installs and not a copy of it.
func shippedRule(t *testing.T) grant {
	t.Helper()
	m := regexp.MustCompile(`/(\^cilock-agent@[^/]+\$)/\.test`).FindStringSubmatch(PolkitRule)
	require.NotNil(t, m, "unit pattern in PolkitRule")
	unit := regexp.MustCompile(m[1])
	verbs := map[string]bool{}
	for _, v := range regexp.MustCompile(`verb === "([a-z-]+)"`).FindAllStringSubmatch(PolkitRule, -1) {
		verbs[v[1]] = true
	}
	require.Len(t, verbs, 5)
	require.Contains(t, PolkitRule, `action.id !== "`+unitsAction+`"`)
	return func(a, u, v string) bool { return a == unitsAction && unit.MatchString(u) && verbs[v] }
}

// box answers every call cilockd makes the way systemd does, with g as the loaded rules. Polkit
// is asked before systemd acts on the unit (dbus-unit.c bus_unit_method_start_generic and
// bus_unit_method_kill, dbus-manager.c method_disable_unit_files_generic, v255), so a granted
// call on a unit that is not there fails after the grant. StartTransientUnit gives polkit no
// unit or verb before v257 and the unit's name from v257, where a name with a fragment is
// refused after polkit (dbus-manager.c transient_unit_from_message). The only units loaded
// here are -.mount and, with the template installed, the agent instance, which is inactive.
func (f *fakeHost) box(g grant, v257 bool) {
	_, err := os.Stat(filepath.Join(f.Root, nodeunit.TemplatePath))
	template := err == nil
	refused := func(prefix string) (reply, bool) {
		return reply{prefix + polkitPrompt + "\nSee system logs for details.\n", true}, true
	}
	f.answer = func(argv string) (reply, bool) {
		cmd, ok := strings.CutPrefix(argv, asCilockd)
		if !ok {
			return reply{}, false
		}
		if rest, ok := strings.CutPrefix(argv, transitRun); ok {
			name := "run-u42.service"
			if u, ok := strings.CutPrefix(rest, "--unit="); ok {
				name, _, _ = strings.Cut(u, " ")
			}
			unit, verb := "", ""
			if v257 {
				unit, verb = name, "start"
			}
			switch {
			case !g(unitsAction, unit, verb):
				return refused(transientFail)
			case v257 && template && name == probeAgent:
				return reply{transientFail + "Unit " + probeAgent + " was already loaded or has a fragment file.\n", true}, true
			}
			return reply{}, true // root ran /bin/true
		}
		args := strings.Fields(strings.TrimPrefix(cmd, "systemctl --no-ask-password "))
		verb, unit := args[0], args[len(args)-1]
		action, prefix := unitsAction, "Failed to "+verb+" "+unit+": "
		switch verb {
		case "kill":
			prefix = "Failed to kill unit " + unit + ": "
		case "reset-failed":
			prefix = "Failed to reset failed state of unit " + unit + ": "
		case "disable", "enable":
			action, prefix = filesAction, "Failed to "+verb+" unit: "
		}
		loaded := unit == "-.mount" || (unit == probeAgent && template)
		switch {
		case (verb == "kill" || verb == "reset-failed") && !loaded:
			return reply{prefix + "Unit " + unit + " not loaded.\n", true}, true // asked before polkit
		case action == filesAction && !g(action, "", ""), action == unitsAction && !g(action, unit, verb):
			return refused(prefix)
		case action == filesAction, verb == "stop" || verb == "try-restart" || verb == "reset-failed":
			if loaded || action == filesAction {
				return reply{}, true // nothing to stop, restart or reset, no unit file to disable
			}
		}
		return reply{prefix + "Unit " + unit + " not found.\n", true}, true // or granted, and nothing to act on
	}
}

// The doctor proves polkit loaded the rule by asking, as cilockd, for something only the rule
// grants, and proves the rule is scoped by asking for its near misses. A rule absent, unloaded,
// or loaded for another name fails; so does one that grants more.
func TestDoctorProvesThePolkitRuleIsLoadedAndAdmitsNothingElse(t *testing.T) {
	rule := shippedRule(t)
	never := func(string, string, string) bool { return false }
	startAnything := func(a, u, v string) bool { return rule(a, u, v) || (a == unitsAction && v == "start") }
	for _, c := range []struct {
		name                          string
		g                             grant
		v257, noTemplate              bool
		loaded, scoped, transientWant string
	}{
		{name: "shipped rule, systemd 255", g: rule, loaded: "pass", scoped: "pass", transientWant: "pass"},
		{name: "shipped rule, systemd 257", g: rule, v257: true, loaded: "pass", scoped: "pass", transientWant: "pass"},
		{name: "no rule loaded", g: never, loaded: "fail", scoped: "pass", transientWant: "pass"},
		{name: "no rule loaded, systemd 257", g: never, v257: true, loaded: "fail", scoped: "pass", transientWant: "pass"},
		{name: "a rule for another name", g: func(a, u, v string) bool { return u == "cilock-agent@other.service" },
			loaded: "fail", scoped: "pass", transientWant: "pass"},
		{name: "a rule that grants cilockd everything", g: func(string, string, string) bool { return true },
			loaded: "pass", scoped: "fail", transientWant: "fail"},
		{name: "a rule that also grants reload", g: func(a, u, v string) bool {
			return rule(a, u, v) || (v == "reload" && strings.HasPrefix(u, "cilock-agent@"))
		},
			loaded: "pass", scoped: "fail", transientWant: "pass"},
		{name: "a rule not anchored at .service", g: func(a, u, v string) bool { return v == "stop" && strings.HasPrefix(u, "cilock-agent@cilockd") },
			loaded: "pass", scoped: "fail", transientWant: "pass"},
		{name: "systemd 257 with the template gone", g: rule, v257: true, noTemplate: true,
			loaded: "fail", scoped: "pass", transientWant: "fail"},
		// #15301 round 1: start on any unit admits a transient root service under any name
		// from 257; the instance-named probe alone hits the template's fragment and passes.
		{name: "the rule plus start on any unit, systemd 255", g: startAnything, loaded: "pass", scoped: "fail", transientWant: "pass"},
		{name: "the rule plus start on any unit, systemd 257", g: startAnything, v257: true, loaded: "pass", scoped: "fail", transientWant: "fail"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFake(t)
			require.NoError(t, Install(f.Host))
			if c.noTemplate {
				require.NoError(t, os.Remove(filepath.Join(f.Root, nodeunit.TemplatePath)))
			}
			f.box(c.g, c.v257)
			got := Doctor(f.Host)
			require.Equal(t, c.loaded, status(got, "polkit-rule-loaded"))
			require.Equal(t, c.scoped, status(got, "polkit-rule-scoped"))
			require.Equal(t, c.transientWant, status(got, "transient-unit-refused"))
			require.Contains(t, f.calls, probeStop)
			require.Contains(t, f.calls, probeUnnamed)
			if c.transientWant == "pass" {
				require.Contains(t, f.calls, probeTransit, "a pass asked for the instance name too")
			}
		})
	}
}

// Every verb the rule could over-grant, on every shape of name it could over-grant it for, on
// systemd 255 and 257, fails the doctor. The one gap: kill and reset-failed act only on a loaded
// unit, and the only off-pattern unit every host has loaded is -.mount, so an extra grant of
// those two verbs confined to cilock-agent@ names is invisible to a probe that changes nothing.
// The polkit-rule check still fails it when it is an edit of this cilock's rule file.
func TestDoctorFailsEveryOverGrant(t *testing.T) {
	rule := shippedRule(t)
	agent := func(u string) bool { return rule(unitsAction, u, "stop") }
	shapes := []struct {
		name  string
		match func(string) bool
	}{
		{"any unit", func(string) bool { return true }},
		{"any name the rule does not match", func(u string) bool { return !agent(u) }},
		{"cilock-agent@ with any suffix", func(u string) bool { return strings.HasPrefix(u, "cilock-agent@") }},
		{"cilock-agent@ after any prefix", func(u string) bool { return strings.Contains(u, "cilock-agent@") && strings.HasSuffix(u, ".service") }},
	}
	extra := map[string]grant{}
	extra["the unit-files action"] = func(a, _, _ string) bool { return a == filesAction }
	extra["any action"] = func(string, string, string) bool { return true }
	for _, verb := range []string{"start", "stop", "restart", "reload", "try-restart", "reset-failed", "kill"} {
		for _, s := range shapes {
			if (verb == "kill" || verb == "reset-failed") && strings.HasPrefix(s.name, "cilock-agent@") {
				continue
			}
			extra[verb+" on "+s.name] = func(a, u, v string) bool { return a == unitsAction && v == verb && s.match(u) }
		}
	}
	for name, more := range extra {
		for _, v257 := range []bool{false, true} {
			f := newFake(t)
			require.NoError(t, Install(f.Host))
			f.box(func(a, u, v string) bool { return rule(a, u, v) || more(a, u, v) }, v257)
			got := Doctor(f.Host)
			failed := false
			for _, check := range []string{"polkit-rule-loaded", "polkit-rule-scoped", "transient-unit-refused"} {
				failed = failed || status(got, check) == "fail"
			}
			require.True(t, failed, "the rule plus %s (systemd 257: %v) passes the doctor", name, v257)
		}
	}
}

// An answer that is not polkit's proves nothing about the rule and fails; polkit's flat "Access
// denied" is a refusal by some other rule and warns; not root skips rather than guessing.
func TestDoctorPolkitProbesFailOnAnyOtherAnswer(t *testing.T) {
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	f.box(shippedRule(t), false)
	model := f.answer
	f.answer = func(argv string) (reply, bool) {
		if strings.HasPrefix(argv, asCilockd) {
			return reply{"runuser: user cilockd does not exist\n", true}, true
		}
		return model(argv)
	}
	for _, name := range []string{"polkit-rule-loaded", "polkit-rule-scoped", "transient-unit-refused"} {
		require.Equal(t, "fail", status(Doctor(f.Host), name), name)
	}
	f.answer = func(argv string) (reply, bool) {
		r, ok := model(argv)
		return reply{strings.Replace(r.out, polkitPrompt, "Access denied", 1), r.fail}, ok
	}
	require.Equal(t, "warn", status(Doctor(f.Host), "polkit-rule-scoped"))
	require.Equal(t, "warn", status(Doctor(f.Host), "transient-unit-refused"))
	f.answer = model
	f.byArgv = map[string]reply{probeUnnamed: {"Access denied: " + transientFail + polkitPrompt + "\n", true}}
	require.Equal(t, "fail", status(Doctor(f.Host), "transient-unit-refused"))
	f.Euid = 1000
	for _, name := range []string{"polkit-rule-loaded", "polkit-rule-scoped", "transient-unit-refused"} {
		require.Equal(t, "skip", status(Doctor(f.Host), name), name)
	}
}

// A rule file that cannot be read is not a rule that is there.
func TestDoctorFailsAnUnreadableRule(t *testing.T) {
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	p := filepath.Join(f.Root, PolkitRulePath)
	require.NoError(t, os.Remove(p))
	require.NoError(t, os.Mkdir(p, 0o755))
	require.Equal(t, "fail", status(Doctor(f.Host), "polkit-rule"))
}

func TestDoctorFailsOldVersionsAndEditedFiles(t *testing.T) {
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	f.output["systemctl"] = "systemd 249 (249.11)\n"
	f.output["pkaction"] = "pkaction version 0.105\n"
	require.Equal(t, "fail", status(Doctor(f.Host), "systemd"))
	require.Equal(t, "fail", status(Doctor(f.Host), "polkit"))
	require.NoError(t, os.WriteFile(filepath.Join(f.Root, nodeunit.TemplatePath), []byte(nodeunit.Template+"\n"), 0o644))
	require.Equal(t, "fail", status(Doctor(f.Host), "template"))
	require.NoError(t, os.Remove(filepath.Join(f.Root, PolkitRulePath)))
	require.Equal(t, "fail", status(Doctor(f.Host), "polkit-rule"))
	require.Equal(t, "warn", status(Doctor(f.Host), "tpm"))
}

func status(checks []Check, name string) string {
	for _, c := range checks {
		if c.Name == name {
			return c.Status
		}
	}
	return "missing"
}

// serveStatus answers node.status on the status socket under root with answer, as a running
// cilockd would, after checking the request is exactly the one node.status line.
func serveStatus(t *testing.T, root, answer string) {
	t.Helper()
	p := filepath.Join(root, nodeevidence.StatusSocketPath)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	ln, err := net.Listen("unix", p)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			if line == `{"type":"node.status"}`+"\n" {
				_, _ = c.Write([]byte(answer + "\n"))
			}
			_ = c.Close()
		}
	}()
}

// Doctor runs as root, and root's view of /proc says nothing about cilockd's (#15246), so the
// same-uid-view check takes cilockd's own answer and names the reason it cannot see (#15247).
func TestDoctorProcView(t *testing.T) {
	for _, tc := range []struct {
		name, answer, status, detail string
	}{
		{"full", `{"type":"node.status.result","proc_view":"full"}`, "pass", "sees every process"},
		{"hidepid", `{"type":"node.status.result","proc_view":"hidepid"}`, "fail", "hidepid"},
		{"pidns", `{"type":"node.status.result","proc_view":"private-pid-namespace"}`, "fail", "private PID namespace"},
		{"pid1", `{"type":"node.status.result","proc_view":"pid1-unreadable"}`, "fail", "/proc/1/status"},
		{"nomount", `{"type":"node.status.result","proc_view":"no-proc-mount"}`, "fail", "no proc mount"},
		{"mountinfo", `{"type":"node.status.result","proc_view":"mountinfo-unreadable"}`, "fail", "mountinfo"},
		{"unknown", `{"type":"node.status.result","proc_view":"partial"}`, "fail", `"partial"`},
		{"old", `{"type":"node.status.result"}`, "warn", "does not report"},
		{"type", `{"type":"launch.result","proc_view":"full"}`, "warn", "launch.result"},
		{"json", `<html>`, "warn", "does not decode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			serveStatus(t, f.Root, tc.answer)
			c := find(t, Doctor(f.Host), "same-uid-view")
			require.Equal(t, tc.status, c.Status, c.Detail)
			require.Contains(t, c.Detail, tc.detail)
		})
	}
	t.Run("none", func(t *testing.T) {
		c := find(t, Doctor(newFake(t).Host), "same-uid-view")
		require.Equal(t, "warn", c.Status)
		require.Contains(t, c.Detail, "rerun once the node serves")
	})
}

func find(t *testing.T, cs []Check, name string) Check {
	t.Helper()
	for _, c := range cs {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no %s check in %+v", name, cs)
	return Check{}
}
