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

package cilockd

import (
	"slices"
	"strings"
	"testing"
)

var testAgent = DarwinAgent{Name: "agent1", UID: 502, GID: 502, Groups: []string{"agent1", "everyone", "localaccounts"}}

// The plan checks every parent root-only before it writes, installs exactly
// the rendered box plist, and bootstraps last.
func TestDarwinEnableAgentPlanInstallsTheBox(t *testing.T) {
	steps, err := DarwinEnableAgentPlan(testAgent, 451, false)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"check /Library/LaunchDaemons and every ancestor: root-owned directory, not group- or other-writable",
		"check /usr/local/libexec/cilockd/cilock-esobs.app/Contents/MacOS and every ancestor: root-owned directory, not group- or other-writable",
		"check /usr/local/libexec/cilockd and every ancestor: root-owned directory, not group- or other-writable",
		"check /private/var/db and every ancestor: root-owned directory, not group- or other-writable",
		"directory /var/db/cilockd-box mode 0755 owner root:wheel (never through a link)",
		"directory /var/db/cilockd-box/agent1 mode 0750 owner _cilockd:502 (never through a link)",
	}
	lines := planLines(steps)
	if len(lines) != len(want)+2 || !slices.Equal(lines[:len(want)], want) {
		t.Fatalf("plan:\n%s", strings.Join(lines, "\n"))
	}
	w := steps[len(want)].Write
	if w == nil || w.Path != "/Library/LaunchDaemons/com.testifysec.cilock-agent.agent1.plist" || w.Mode != 0o644 {
		t.Fatalf("step %d is %s, want the box plist written root-owned 0644", len(want), steps[len(want)])
	}
	if last := lines[len(lines)-1]; last != "/bin/launchctl bootstrap system /Library/LaunchDaemons/com.testifysec.cilock-agent.agent1.plist" {
		t.Fatalf("last step %q, want the bootstrap", last)
	}

	// What is written is the template rendered for this agent and this node,
	// read as launchd reads it.
	m := decodePlist(t, string(w.Content))
	if m["Label"] != "com.testifysec.cilock-agent.agent1" || m["UserName"] != "agent1" || m["RunAtLoad"] != false || m["KeepAlive"] != false {
		t.Errorf("box plist identity: %#v", m)
	}
	args, _ := m["ProgramArguments"].([]plistValue)
	wantArgs := []plistValue{"/usr/local/libexec/cilockd/cilock-esobs.app/Contents/MacOS/cilock-esobs", "--report-socket",
		"/var/db/cilockd-box/agent1/report.sock", "--", "/usr/local/libexec/cilockd/cilock", "node", "shim", "--instance", "agent1"}
	if !slices.Equal(args, wantArgs) {
		t.Errorf("ProgramArguments = %#v, want the observer running the shim", args)
	}
	socks, _ := m["Sockets"].(map[string]plistValue)
	start, _ := socks["start"].(map[string]plistValue)
	if len(socks) != 1 || len(start) != 3 || start["SockPathName"] != "/var/db/cilockd-box/agent1.start.sock" ||
		start["SockPathOwner"] != "451" || start["SockPathMode"] != "384" {
		t.Errorf("Sockets = %#v, want one start socket owned by the node, mode 0600", socks)
	}
	env, _ := m["EnvironmentVariables"].(map[string]plistValue)
	if len(env) != 1 || env["CILOCK_EXPERIMENTAL_NODE"] != "1" {
		t.Errorf("EnvironmentVariables = %#v", env)
	}
	if len(m) != 9 {
		t.Errorf("box plist has %d keys; a key no test names was added", len(m))
	}
}

// A job launchd already has is booted out before the new plist is written,
// so the plist on disk and the job launchd runs are the same.
func TestDarwinEnableAgentPlanReplacesALoadedJob(t *testing.T) {
	steps, err := DarwinEnableAgentPlan(testAgent, 451, true)
	if err != nil {
		t.Fatal(err)
	}
	lines := planLines(steps)
	bootout := slices.Index(lines, "/bin/launchctl bootout system/com.testifysec.cilock-agent.agent1")
	if bootout < 0 || steps[bootout+1].Write == nil {
		t.Fatalf("plan:\n%s", strings.Join(lines, "\n"))
	}
}

// The account must be a dedicated person-range account with a group of its
// own that reaches nothing outside the box, and the node uid must be the
// role account's. Each refusal plans nothing.
func TestDarwinEnableAgentPlanRefuses(t *testing.T) {
	with := func(f func(*DarwinAgent)) DarwinAgent {
		a := testAgent
		a.Groups = slices.Clone(testAgent.Groups)
		f(&a)
		return a
	}
	cases := map[string]struct {
		a    DarwinAgent
		node int
	}{
		"system uid":        {with(func(a *DarwinAgent) { a.UID = 500 }), 451},
		"root uid":          {with(func(a *DarwinAgent) { a.UID = 0 }), 451},
		"node uid":          {with(func(a *DarwinAgent) { a.UID = 451 }), 451},
		"staff primary":     {with(func(a *DarwinAgent) { a.GID = 20 }), 451},
		"wheel primary":     {with(func(a *DarwinAgent) { a.GID = 0 }), 451},
		"node gid":          {with(func(a *DarwinAgent) { a.GID = 451 }), 451},
		"admin":             {with(func(a *DarwinAgent) { a.Groups = append(a.Groups, "admin") }), 451},
		"_developer":        {with(func(a *DarwinAgent) { a.Groups = append(a.Groups, "_developer") }), 451},
		"_cilockd group":    {with(func(a *DarwinAgent) { a.Groups = append(a.Groups, "_cilockd") }), 451},
		"reserved name":     {with(func(a *DarwinAgent) { a.Name = "root" }), 451},
		"markup in name":    {with(func(a *DarwinAgent) { a.Name = "a<b" }), 451},
		"path in name":      {with(func(a *DarwinAgent) { a.Name = "../x" }), 451},
		"node uid root":     {testAgent, 0},
		"node uid too low":  {testAgent, 449},
		"node uid too high": {testAgent, 500},
	}
	for name, c := range cases {
		if steps, err := DarwinEnableAgentPlan(c.a, c.node, false); err == nil || steps != nil {
			t.Errorf("%s: planned %d steps, err %v", name, len(steps), err)
		}
	}
}
