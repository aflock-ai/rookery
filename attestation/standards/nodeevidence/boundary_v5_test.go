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

package nodeevidence

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
)

const (
	testPlistTemplate = "1111111111111111111111111111111111111111111111111111111111111111"
	testSeatbelt      = "2222222222222222222222222222222222222222222222222222222222222222"
	testJobPID        = 4242
	// testAgentPID is the shim, then the agent: the observer's child, never the job itself.
	testAgentPID = 4243
	// testAgentCDHash is the agent image's cdhash, as hello names it.
	testAgentCDHash = "5f19bb188c7df5a9948408bfd10a69a6d3a4457c"
)

// darwinCase is valid(t) carried over to a Mac: the same registration,
// collection and launch, a launch-boundary/v5 receipt signed by the same node
// key, the darwin published sets, and the launch-privilege statement.
type darwinCase struct {
	in  Inputs
	p   Policy
	st  intoto.Statement // the receipt statement, predicate not yet set
	lb  LaunchBoundaryV5
	ps  intoto.Statement // the privilege statement
	lp  LaunchPrivilege
	uid int
}

func exampleDarwin(t *testing.T, v4 LaunchBoundary) LaunchBoundaryV5 {
	t.Helper()
	pr := ProfileSeatbelt{Kind: ProfileKindLaunchdSeatbelt, Label: LabelPrefix + "agent1", User: "agent1",
		PlistTemplateSHA256: testPlistTemplate, SeatbeltSHA256: testSeatbelt}
	d, err := BoundaryDigestV5(pr)
	if err != nil {
		t.Fatal(err)
	}
	pr.BoundarySHA256 = d
	denied := make([]SandboxDenied, 0, len(RequiredDarwinDeniedPaths))
	for _, p := range RequiredDarwinDeniedPaths {
		denied = append(denied, SandboxDenied{Path: p, Status: "denied"})
	}
	return LaunchBoundaryV5{
		Launch:  v4.Launch,
		Host:    HostDarwin{OS: "darwin", OSVersion: "27.2", Kernel: "26.2.0", Launchd: "7.0.0"},
		Profile: pr,
		Agent:   v4.Agent,
		Session: SessionDarwin{KeySHA256: v4.Session.KeySHA256, KeyCustody: v4.Session.KeyCustody, Principal: v4.Session.Principal,
			Job: LaunchdJob{Label: LabelPrefix + "agent1", Runs: 1, PID: testJobPID, AgentPID: testAgentPID, AgentCDHash: testAgentCDHash}},
		Readback: []Fact{{Fact: FactUID, Value: strconv.Itoa(v4.Agent.UID), Status: StatusObserved, Source: "node:/proc_pidinfo"},
			{Fact: FactStartSocketMode, Value: "0600", Status: StatusObserved, Source: "node:/lstat"},
			{Fact: FactStartSocketOwnerIsNode, Value: "true", Status: StatusObserved, Source: "node:/lstat"}},
		Sandbox:  Sandbox{Status: StatusObserved, Source: "node:sandbox_check", PID: testAgentPID, NetworkIP: "denied", DeniedPaths: denied},
		Egress:   Egress{Mode: EgressModeNone},
		Coverage: CoverageV5{LaterImages: "not-covered", SameUIDOutsideUnit: "none-at-launch", Descendants: DescendantsES},
	}
}

func newDarwin(t *testing.T) *darwinCase {
	t.Helper()
	in, p := valid(t)
	st, v4 := openStatement(t, in)
	st.PredicateType = BoundaryV5PredicateType
	c := &darwinCase{in: in, p: p, st: st, lb: exampleDarwin(t, v4), uid: v4.Agent.UID}
	c.p.PublishedPlistTemplates = []string{testPlistTemplate}
	c.p.PublishedSeatbeltProfiles = []string{testSeatbelt}
	c.p.PublishedShimCDHashes = []string{testShimCDHash}
	c.p.PublishedSandboxExecCDHashes = []string{testSandboxExecCDHash}
	c.lp = examplePrivilege()
	c.lp.LaunchID, c.lp.ReceiptGitoid = v4.Launch.ID, gitoidPrefix+in.Receipt.Gitoid
	c.lp.RootExecs = boxChain(testAgentCDHash)
	c.ps = intoto.Statement{Type: intoto.StatementTypeV1, Subject: slices.Clone(st.Subject), PredicateType: PrivilegePredicateType}
	c.sign(t)
	return c
}

// sign re-signs the receipt and the privilege statement from c's fields.
func (c *darwinCase) sign(t *testing.T) {
	t.Helper()
	c.st.Predicate = mustJSON(t, c.lb)
	c.in.Receipt.Envelope = signPayload(t, "nodeevidence-test-node", mustJSON(t, c.st))
	c.in.Privilege = []dsse.Envelope{signPrivilege(t, "nodeevidence-test-node", c.ps, c.lp)}
}

func (c *darwinCase) redigest(t *testing.T) {
	t.Helper()
	d, err := BoundaryDigestV5(c.lb.Profile)
	if err != nil {
		t.Fatal(err)
	}
	c.lb.Profile.BoundarySHA256 = d
}

// The positive control: every darwin row holds, and the one refusal is B3,
// because the vectors' node is a TPM key and a v5 receipt needs a Mac's.
// Until lane aat's registration adds a Mac format, no v5 receipt is credited.
func TestVerifyDarwinRowsHoldAndB3RefusesATPMNode(t *testing.T) {
	c := newDarwin(t)
	r := Verify(c.in, c.p)
	if r.Credited || len(r.Failed) != 1 || r.Failed[0].Check != CheckTPMAttested {
		t.Fatalf("want exactly one B3 refusal (a TPM node signing a darwin receipt), got credited %v %+v", r.Credited, r.Failed)
	}
}

// A required denied path the node observed absent (rcv 2026-10-25: ENOENT, no
// symlink, no ancestor the agent uid can write) holds B4m as a denial does: a
// Mac without Docker Desktop has no docker.sock, and refusing it would refuse
// every such Mac. Only the reading's own failure stays unknown, and refused.
func TestVerifyDarwinTakesAnObservedAbsentPath(t *testing.T) {
	for i, p := range RequiredDarwinDeniedPaths {
		c := newDarwin(t)
		c.lb.Sandbox.DeniedPaths[i].Status = DeniedObservedAbsent
		c.sign(t)
		r := Verify(c.in, c.p)
		if len(r.Failed) != 1 || r.Failed[0].Check != CheckTPMAttested {
			t.Fatalf("%s observed absent: want only the B3 refusal, got %+v", p, r.Failed)
		}
	}
}

// Publishing the darwin sets cannot credit a v5 receipt under a non-Mac key
// (Codex on #14857): every non-darwin attestation format is refused at B3.
func TestVerifyV5NeedsAMacKey(t *testing.T) {
	for _, af := range []string{"TPM", "NONE", ""} {
		c := newDarwin(t)
		c.in.Registration.Predicate.AttestationFormat = af
		r := Verify(c.in, c.p)
		if r.Credited || !slices.ContainsFunc(r.Failed, func(f Failure) bool {
			return f.Check == CheckTPMAttested && strings.Contains(f.Reason, "Mac-attested")
		}) {
			t.Errorf("format %q: want the v5 B3 refusal, got %+v", af, r.Failed)
		}
	}
}

func TestVerifyRefusesADarwinReceipt(t *testing.T) {
	cases := []struct {
		name string
		want Check
		mut  func(t *testing.T, c *darwinCase)
	}{
		// B4
		{"no published darwin sets", CheckProfile, func(_ *testing.T, c *darwinCase) {
			c.p.PublishedPlistTemplates, c.p.PublishedSeatbeltProfiles = nil, nil
		}},
		{"unpublished plist template", CheckProfile, func(t *testing.T, c *darwinCase) { c.lb.Profile.PlistTemplateSHA256 = hex64("7"); c.redigest(t) }},
		{"unpublished Seatbelt profile", CheckProfile, func(t *testing.T, c *darwinCase) { c.lb.Profile.SeatbeltSHA256 = hex64("7"); c.redigest(t) }},
		{"stale boundary digest", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Profile.BoundarySHA256 = hex64("7") }},
		{"label for another user", CheckProfile, func(t *testing.T, c *darwinCase) { c.lb.Profile.User = "root"; c.redigest(t) }},
		{"label outside the box namespace", CheckProfile, func(t *testing.T, c *darwinCase) {
			c.lb.Profile.Label, c.lb.Profile.User = "com.apple.sshd", "sshd"
			c.redigest(t)
		}},
		{"a systemd kind under the v5 type", CheckProfile, func(t *testing.T, c *darwinCase) { c.lb.Profile.Kind = "systemd-unit"; c.redigest(t) }},
		// B4: the start socket is the box's authorisation (M1): any mode but
		// 0600, an owner other than the node, or a reading that is not the
		// node's own, once, admits a launch another uid started.
		{"start socket mode 0666", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Readback[1].Value = "0666" }},
		{"start socket mode 0660", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Readback[1].Value = "0660" }},
		{"start socket mode spelled 600", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Readback[1].Value = "600" }},
		{"start socket owned by another uid", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Readback[2].Value = "false" }},
		{"start socket owner empty", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Readback[2].Value = "" }},
		{"start socket mode not read", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Readback = slices.Delete(c.lb.Readback, 1, 2) }},
		{"start socket owner not read", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Readback = c.lb.Readback[:2] }},
		{"start socket mode read twice", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Readback = append(c.lb.Readback, c.lb.Readback[1]) }},
		{"start socket owner read twice, once false", CheckProfile, func(_ *testing.T, c *darwinCase) {
			f := c.lb.Readback[2]
			f.Value = "false"
			c.lb.Readback = append(c.lb.Readback, f)
		}},
		{"start socket mode configured", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Readback[1].Status = StatusConfigured }},
		{"start socket owner unavailable", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Readback[2].Status = StatusUnavailable }},
		{"start socket read by the shim", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Readback[1].Source = "shim:/lstat" }},
		// B4: the session names the box's own launchd job (section 2.1).
		{"job of another box", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Session.Job.Label = LabelPrefix + "agent2" }},
		{"job outside the box namespace", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Session.Job.Label = "com.apple.sshd" }},
		{"job with no pid", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Session.Job.PID = 0 }},
		{"job with no agent pid", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Session.Job.AgentPID, c.lb.Sandbox.PID = 0, 0 }},
		{"unsigned agent (no cdhash)", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Session.Job.AgentCDHash = "" }},
		{"agent cdhash is a sha256", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Session.Job.AgentCDHash = strings.Repeat("a", 64) }},
		// The job's process is the ES observer, which is never sandboxed
		// (macos-es-observer.md section 13.3): an agent pid naming it is refused.
		{"agent pid is the job's (the observer)", CheckProfile, func(_ *testing.T, c *darwinCase) {
			c.lb.Session.Job.AgentPID, c.lb.Sandbox.PID = testJobPID, testJobPID
		}},
		{"job never started", CheckProfile, func(_ *testing.T, c *darwinCase) { c.lb.Session.Job.Runs = 0 }},
		// B4m: the sandbox reading binds to the agent's pid (M2, section 2.2).
		{"sandbox read on another pid", CheckMounts, func(_ *testing.T, c *darwinCase) { c.lb.Sandbox.PID = testAgentPID + 1 }},
		{"sandbox read on the job's pid (the observer)", CheckMounts, func(_ *testing.T, c *darwinCase) { c.lb.Sandbox.PID = testJobPID }},
		{"sandbox read on no pid", CheckMounts, func(_ *testing.T, c *darwinCase) { c.lb.Sandbox.PID = 0 }},
		// B7 reads the darwin session's key members as it reads v4's.
		{"session key not the subject", CheckSessionBinding, func(_ *testing.T, c *darwinCase) { c.lb.Session.KeySHA256 = hex64("9") }},
		{"session key custody", CheckSessionBinding, func(_ *testing.T, c *darwinCase) { c.lb.Session.KeyCustody = "agent" }},
		{"session principal", CheckSessionBinding, func(_ *testing.T, c *darwinCase) { c.lb.Session.Principal = "" }},
		// B4m
		{"sandbox not read", CheckMounts, func(_ *testing.T, c *darwinCase) {
			c.lb.Sandbox = Sandbox{Status: StatusUnavailable, Source: "node:sandbox_check", NetworkIP: "unknown", DeniedPaths: []SandboxDenied{}}
		}},
		{"sandbox read by the shim (Declared)", CheckMounts, func(_ *testing.T, c *darwinCase) { c.lb.Sandbox.Source = "shim:sandbox_check" }},
		{"IP networking allowed", CheckMounts, func(_ *testing.T, c *darwinCase) { c.lb.Sandbox.NetworkIP = "allowed" }},
		{"IP networking unknown", CheckMounts, func(_ *testing.T, c *darwinCase) { c.lb.Sandbox.NetworkIP = "unknown" }},
		{"a denied path omitted", CheckMounts, func(_ *testing.T, c *darwinCase) { c.lb.Sandbox.DeniedPaths = c.lb.Sandbox.DeniedPaths[1:] }},
		{"a denied path reachable", CheckMounts, func(_ *testing.T, c *darwinCase) { c.lb.Sandbox.DeniedPaths[0].Status = "allowed" }},
		{"a denied path unknown", CheckMounts, func(_ *testing.T, c *darwinCase) { c.lb.Sandbox.DeniedPaths[0].Status = "unknown" }},
		{"a denied path twice, once allowed", CheckMounts, func(_ *testing.T, c *darwinCase) {
			c.lb.Sandbox.DeniedPaths = append(c.lb.Sandbox.DeniedPaths, SandboxDenied{Path: RequiredDarwinDeniedPaths[0], Status: "allowed"})
		}},
		// B5
		{"box runs as another uid", CheckReadback, func(_ *testing.T, c *darwinCase) { c.lb.Readback[0].Value = "0" }},
		{"uid not read", CheckReadback, func(_ *testing.T, c *darwinCase) { c.lb.Readback = []Fact{} }},
		{"uid read twice", CheckReadback, func(_ *testing.T, c *darwinCase) { c.lb.Readback = append(c.lb.Readback, c.lb.Readback[0]) }},
		{"uid configured, not observed", CheckReadback, func(_ *testing.T, c *darwinCase) { c.lb.Readback[0].Status = StatusConfigured }},
		{"another fact failed", CheckReadback, func(_ *testing.T, c *darwinCase) {
			c.lb.Readback = append(c.lb.Readback, Fact{Fact: "sandboxed", Status: StatusFailed, Source: "node:/sandbox_check"})
		}},
		{"egress through a proxy", CheckReadback, func(_ *testing.T, c *darwinCase) { c.lb.Egress.Mode = "proxy-socket" }},
		{"no launch-privilege statement", CheckReadback, func(_ *testing.T, c *darwinCase) { c.lp.Status = StatusUnavailable }},
		{"a privilege change", CheckReadback, func(_ *testing.T, c *darwinCase) { c.lp.PrivilegeChanges, c.lp.ChangesOmitted = 1, 1 }},
		// B9
		{"shared uid", CheckCoverage, func(_ *testing.T, c *darwinCase) { c.lb.Launch.UIDExclusive = false }},
		{"descendants scoped by cgroup", CheckCoverage, func(_ *testing.T, c *darwinCase) { c.lb.Coverage.Descendants = "cgroup" }},
		{"same-uid process outside the box", CheckCoverage, func(_ *testing.T, c *darwinCase) { c.lb.Coverage.SameUIDOutsideUnit = "present" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newDarwin(t)
			tc.mut(t, c)
			c.sign(t)
			r := Verify(c.in, c.p)
			if r.Credited || !slices.ContainsFunc(r.Failed, func(f Failure) bool { return f.Check == tc.want }) {
				t.Fatalf("credited %v, failed %+v; want %s among them", r.Credited, r.Failed, tc.want)
			}
		})
	}
	t.Run("no privilege envelope at all", func(t *testing.T) {
		c := newDarwin(t)
		c.in.Privilege = nil
		if got := readbackFailures(Verify(c.in, c.p)); len(got) == 0 {
			t.Fatal("B5 passed with no launch-privilege statement")
		}
	})
}

// The verifier picks the darwin rows by the verified type: a v4 receipt that
// claims a seatbelt kind still meets every Linux row, and fails them.
func TestVerifyDispatchesOnTheVerifiedType(t *testing.T) {
	c := newDarwin(t)
	c.st.PredicateType = BoundaryPredicateType
	c.sign(t)
	r := Verify(c.in, c.p)
	if r.Credited || !slices.ContainsFunc(r.Failed, func(f Failure) bool { return f.Check == CheckProfile }) {
		t.Fatalf("a v5 body under the v4 type was read as darwin: credited %v, %+v", r.Credited, r.Failed)
	}
}

// A v5 receipt is read exactly: a member missing, null, spelled in another
// case, or spelled twice is refused, never read as zero or false.
func TestVerifyReadsADarwinReceiptExactly(t *testing.T) {
	for name, edit := range map[string][2]string{
		"network_ip absent":        {`"network_ip":"denied",`, ``},
		"uid_exclusive null":       {`"uid_exclusive":true`, `"uid_exclusive":null`},
		"descendants aliased":      {`"descendants":"es-descendants"`, `"descendants":"cgroup","Descendants":"es-descendants"`},
		"network_ip spelled twice": {`"network_ip":"denied"`, `"network_ip":"allowed","network_ip":"denied"`},
		"an extra member":          {`"egress":{`, `"note":"x","egress":{`},
		"predicateType aliased":    {`"predicateType":"` + BoundaryV5PredicateType + `"`, `"predicateType":"` + BoundaryV5PredicateType + `","PredicateType":"x"`},
	} {
		t.Run(name, func(t *testing.T) {
			c := newDarwin(t)
			c.st.Predicate = mustJSON(t, c.lb)
			b := mustJSON(t, c.st)
			if !bytes.Contains(b, []byte(edit[0])) {
				t.Fatalf("%s not in %s", edit[0], b)
			}
			c.in.Receipt.Envelope = signPayload(t, "nodeevidence-test-node", bytes.Replace(b, []byte(edit[0]), []byte(edit[1]), 1))
			r := Verify(c.in, c.p)
			if r.Credited || r.Failed[0].Check != CheckReceiptSignature {
				t.Fatalf("want B1 first, got credited %v %+v", r.Credited, r.Failed)
			}
		})
	}
	// launch.ended_at is v4's one nullable member and stays null in v5.
	c := newDarwin(t)
	if !strings.Contains(string(mustJSON(t, c.lb)), `"ended_at":null`) {
		t.Fatal("the fixture's ended_at is not null")
	}
}

func TestBoundaryV5Schema(t *testing.T) {
	s := compile(t, BoundaryV5Schema())
	c := newDarwin(t)
	set := func(path string, v any) func(map[string]any) {
		return func(m map[string]any) {
			keys := strings.Split(path, ".")
			for _, k := range keys[:len(keys)-1] {
				m = m[k].(map[string]any)
			}
			m[keys[len(keys)-1]] = v
		}
	}
	unread := func(m map[string]any) {
		m["sandbox"] = map[string]any{"status": StatusUnavailable, "source": "node:sandbox_check", "pid": 0, "network_ip": "unknown", "denied_paths": []any{}}
	}
	cases := []struct {
		name string
		mut  func(map[string]any)
		ok   bool
	}{
		{"example", func(map[string]any) {}, true},
		{"sandbox unread", unread, true},
		{"sandbox unread but says denied", func(m map[string]any) { unread(m); set("sandbox.network_ip", "denied")(m) }, false},
		{"sandbox unread but carries rows", func(m map[string]any) {
			unread(m)
			set("sandbox.denied_paths", []any{map[string]any{"path": "/x", "status": "denied"}})(m)
		}, false},
		{"systemd kind", set("profile.kind", "systemd-unit"), false},
		{"linux host", set("host.os", "linux"), false},
		{"cgroup descendants", set("coverage.descendants", "cgroup"), false},
		{"label outside the namespace", set("profile.label", "com.apple.sshd"), false},
		{"extra member", set("note", "x"), false},
		{"v4 mounts member", set("mounts", map[string]any{}), false},
		{"v4 session cgroup", set("session.cgroup", "/x"), false},
		{"v4 session main pid", set("session.main_pid", 1), false},
		{"job pid zero", set("session.job.pid", 0), false},
		{"job agent pid zero", set("session.job.agent_pid", 0), false},
		{"job agent pid missing", func(m map[string]any) { delete(m["session"].(map[string]any)["job"].(map[string]any), "agent_pid") }, false},
		{"job agent cdhash missing", func(m map[string]any) { delete(m["session"].(map[string]any)["job"].(map[string]any), "agent_cdhash") }, false},
		{"job agent cdhash empty", set("session.job.agent_cdhash", ""), false},
		{"job agent cdhash upper case", set("session.job.agent_cdhash", "5F19BB188C7DF5A9948408BFD10A69A6D3A4457C"), false},
		{"job label outside the namespace", set("session.job.label", "com.apple.sshd"), false},
		{"observed sandbox on pid zero", set("sandbox.pid", 0), false},
		{"denied path observed absent", set("sandbox.denied_paths", []any{map[string]any{"path": "/var/run/docker.sock", "status": "observed-absent"}}), true},
		{"denied path absent (no such status)", set("sandbox.denied_paths", []any{map[string]any{"path": "/var/run/docker.sock", "status": "absent"}}), false},
		{"unread sandbox names a pid", func(m map[string]any) { unread(m); set("sandbox.pid", 7)(m) }, false},
	}
	for _, tc := range cases {
		m := asMap(t, c.lb)
		tc.mut(m)
		if err := s.Validate(m); (err == nil) != tc.ok {
			t.Errorf("%s: valid=%v, want %v (%v)", tc.name, err == nil, tc.ok, err)
		}
	}
}

// Each profile member moves the digest; the digest ignores its own member.
func TestBoundaryDigestV5(t *testing.T) {
	base := newDarwin(t).lb.Profile
	d0, err := BoundaryDigestV5(base)
	if err != nil {
		t.Fatal(err)
	}
	same := base
	same.BoundarySHA256 = hex64("9")
	if d, _ := BoundaryDigestV5(same); d != d0 {
		t.Fatal("the digest reads its own member")
	}
	for name, mut := range map[string]func(*ProfileSeatbelt){
		"kind":     func(p *ProfileSeatbelt) { p.Kind = "x" },
		"label":    func(p *ProfileSeatbelt) { p.Label += "x" },
		"user":     func(p *ProfileSeatbelt) { p.User += "x" },
		"plist":    func(p *ProfileSeatbelt) { p.PlistTemplateSHA256 = hex64("8") },
		"seatbelt": func(p *ProfileSeatbelt) { p.SeatbeltSHA256 = hex64("8") },
	} {
		p := base
		mut(&p)
		if d, _ := BoundaryDigestV5(p); d == d0 {
			t.Errorf("%s does not move the digest", name)
		}
	}
	bad := base
	bad.User = "\xff"
	if _, err := BoundaryDigestV5(bad); err == nil {
		t.Error("invalid UTF-8 digested")
	}
}
