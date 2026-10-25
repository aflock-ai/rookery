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
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The hand-written half of the formal/receipt-v5 suites. The cases and their
// expected verdicts are the model's (formal_v5_agentpid_leangen_test.go);
// this file only turns a case's field
// values into a real, signed v5 receipt and calls Verify. It is trusted and
// unverified, so it refuses any value it does not know and checks that every
// deviation changed the signed bytes.

type formalV5Field struct {
	Name   string
	Values []string
}

type formalV5Case struct {
	Name string
	Set  map[string]string // fields that differ from the base, by value label
	Want []string          // the darwin B-rows the model expects to fail, besides B3
}

// formalV5Order is the order the model reports B-rows in; B3 is left out
// because every case fails it (a TPM registration, #14879).
var formalV5Order = []Check{CheckReceiptSignature, CheckRegistration, CheckProfile, CheckMounts,
	CheckReadback, CheckAgentMeasured, CheckSessionBinding, CheckReceiptTime, CheckCoverage}

func runFormalV5(t *testing.T, fields []formalV5Field, cases []formalV5Case) {
	t.Helper()
	base := map[string]string{}
	known := map[string][]string{}
	for _, f := range fields {
		base[f.Name], known[f.Name] = f.Values[0], f.Values
	}
	baseCase := formalV5Build(t, base)
	baseBytes := formalV5Fingerprint(baseCase)
	// The base passes every darwin row, checked before any case and whatever
	// -run selects, so no refusal below can be the helper's broken receipt.
	if got := formalV5Rows(t, Verify(baseCase.in, baseCase.p)); len(got) != 0 {
		t.Fatalf("the base receipt fails darwin rows %v: every refusal could be the helper's", got)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			v := map[string]string{}
			for k, x := range base {
				v[k] = x
			}
			bytesMove := false
			for k, x := range tc.Set {
				if !slices.Contains(known[k], x) {
					t.Fatalf("the model names %s=%s, which this helper does not know", k, x)
				}
				v[k] = x
				bytesMove = true
			}
			c := formalV5Build(t, v)
			if moved := formalV5Fingerprint(c) != baseBytes; moved != bytesMove {
				t.Fatalf("deviation %v moved the signed receipt or policy: %v, want %v", tc.Set, moved, bytesMove)
			}
			r := Verify(c.in, c.p)
			if len(tc.Want) == 1 && tc.Want[0] == string(CheckReceiptSignature) {
				if r.Credited || len(r.Failed) == 0 || r.Failed[0].Check != CheckReceiptSignature {
					t.Fatalf("want the exact read to refuse first (B1), got credited %v %+v", r.Credited, r.Failed)
				}
				return
			}
			got := formalV5Rows(t, r)
			if !slices.Equal(got, tc.Want) {
				t.Fatalf("failed rows %v, the model expects %v (%+v)", got, tc.Want, r.Failed)
			}
		})
	}
}

// formalV5Rows is the darwin B-rows a result fails, in formalV5Order. It
// fails the test unless the result is refused and B3 is among them: every
// case is a TPM node signing a v5 receipt (#14879).
func formalV5Rows(t *testing.T, r Result) []string {
	t.Helper()
	seen := map[Check]bool{}
	for _, f := range r.Failed {
		seen[f.Check] = true
	}
	if r.Credited || !seen[CheckTPMAttested] {
		t.Fatalf("want a refusal that includes B3 (a TPM node signing a v5 receipt), got credited %v %+v", r.Credited, r.Failed)
	}
	got := []string{}
	for _, ck := range formalV5Order {
		if seen[ck] {
			got = append(got, string(ck))
		}
	}
	return got
}

// formalV5Fingerprint is what a deviation must move: the signed receipt and
// launch-privilege payloads and the published darwin sets.
func formalV5Fingerprint(c *darwinCase) string {
	return string(c.in.Receipt.Envelope.Payload) + "|" + string(c.in.Privilege[0].Payload) + "|" + strings.Join(c.p.PublishedPlistTemplates, ",") +
		"|" + strings.Join(c.p.PublishedSeatbeltProfiles, ",") + "|" + strings.Join(c.p.PublishedShimCDHashes, ",") +
		"|" + strings.Join(c.p.PublishedSandboxExecCDHashes, ",")
}

func formalV5Atoi(t *testing.T, field, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatalf("%s=%q is not a number", field, s)
	}
	return n
}

// formalV5Build makes the signed receipt one case describes.
func formalV5Build(t *testing.T, v map[string]string) *darwinCase {
	t.Helper()
	c := newDarwin(t)
	lb := &c.lb
	bad := func(k string) { t.Fatalf("no realization for %s=%q", k, v[k]) }

	// B4: the profile, then its digest, then the job.
	lb.Profile.Kind = v["kind"]
	switch v["label"] {
	case "own":
	case "otherUser":
		lb.Profile.User = "root"
	case "outside":
		lb.Profile.Label, lb.Profile.User = "com.apple.sshd", "sshd"
	default:
		bad("label")
	}
	switch v["plist"] {
	case "published":
	case "unpublished":
		lb.Profile.PlistTemplateSHA256 = hex64("7")
	default:
		bad("plist")
	}
	switch v["seatbelt"] {
	case "published":
	case "unpublished":
		lb.Profile.SeatbeltSHA256 = hex64("8")
	default:
		bad("seatbelt")
	}
	c.redigest(t)
	switch v["digest"] {
	case "recomputes":
	case "stale":
		lb.Profile.BoundarySHA256 = hex64("9")
	default:
		bad("digest")
	}
	switch v["jobLabel"] {
	case "box":
		lb.Session.Job.Label = lb.Profile.Label
	case "otherBox":
		lb.Session.Job.Label = LabelPrefix + "agent2"
	case "outside":
		lb.Session.Job.Label = "com.apple.cron"
	default:
		bad("jobLabel")
	}
	lb.Session.Job.Runs = formalV5Atoi(t, "jobRuns", v["jobRuns"])
	lb.Session.Job.PID = formalV5Atoi(t, "jobPid", v["jobPid"])
	agentAbsent := v["agentPid"] == "absent"
	if !agentAbsent {
		lb.Session.Job.AgentPID = formalV5Atoi(t, "agentPid", v["agentPid"])
	}
	switch v["agentCDHash"] {
	case "ok", "absent": // absent: a well-formed value, then the member deleted below
		lb.Session.Job.AgentCDHash = testAgentCDHash
	case "empty":
		lb.Session.Job.AgentCDHash = ""
	case "malformed":
		lb.Session.Job.AgentCDHash = strings.ToUpper(testAgentCDHash)
	default:
		bad("agentCDHash")
	}

	// B4 start socket and B5 read-back rows, in the fixture's order.
	reading := func(k string, row Fact) []Fact {
		switch v[k] {
		case "node":
			return []Fact{row}
		case "configured":
			row.Status = StatusConfigured
			return []Fact{row}
		case "shim":
			row.Source = strings.Replace(row.Source, "node:", "shim:", 1)
			return []Fact{row}
		case "absent":
			return nil
		case "twice":
			return []Fact{row, row}
		case "lookalike":
			row.Source = strings.Replace(row.Source, "node:", "shim:node", 1)
			return []Fact{row}
		}
		bad(k)
		return nil
	}
	switch v["agentUid"] {
	case "agent":
	case "root":
		lb.Agent.UID = 0
	default:
		bad("agentUid")
	}
	uid := strconv.Itoa(lb.Agent.UID)
	switch v["uidValue"] {
	case "agent":
	case "other":
		uid = strconv.Itoa(lb.Agent.UID + 1)
	default:
		bad("uidValue")
	}
	owner := v["sockOwner"]
	if owner == "empty" {
		owner = ""
	}
	rb := []Fact{}
	rb = append(rb, reading("uidRead", Fact{Fact: FactUID, Value: uid, Status: StatusObserved, Source: "node:/proc_pidinfo"})...)
	rb = append(rb, reading("sockModeRead", Fact{Fact: FactStartSocketMode, Value: v["sockMode"], Status: StatusObserved, Source: "node:/lstat"})...)
	rb = append(rb, reading("sockOwnerRead", Fact{Fact: FactStartSocketOwnerIsNode, Value: owner, Status: StatusObserved, Source: "node:/lstat"})...)
	switch v["failedFact"] {
	case "none":
	case "present":
		rb = append(rb, Fact{Fact: "sandboxed", Status: StatusFailed, Source: "node:/sandbox_check"})
	default:
		bad("failedFact")
	}
	lb.Readback = rb

	// B4m: the sandbox reading.
	sb := Sandbox{PID: formalV5Atoi(t, "sbPid", v["sbPid"]), NetworkIP: v["net"], DeniedPaths: []SandboxDenied{}}
	switch v["sbStatus"] {
	case "observed":
		sb.Status = StatusObserved
	case "unavailable":
		sb.Status = StatusUnavailable
	case "failed":
		sb.Status = StatusFailed
	default:
		bad("sbStatus")
	}
	switch v["sbSource"] {
	case "node":
		sb.Source = "node:sandbox_check"
	case "shim":
		sb.Source = "shim:sandbox_check"
	case "lookalike":
		sb.Source = "node:sandbox_check_v2"
	default:
		bad("sbSource")
	}
	for i, k := range []string{"docker", "keychain"} {
		p := RequiredDarwinDeniedPaths[i]
		switch v[k] {
		case "denied", "allowed", "unknown":
			sb.DeniedPaths = append(sb.DeniedPaths, SandboxDenied{Path: p, Status: v[k]})
		case "absent":
		case "twiceDenied":
			sb.DeniedPaths = append(sb.DeniedPaths, SandboxDenied{Path: p, Status: "denied"}, SandboxDenied{Path: p, Status: "denied"})
		case "twiceOneAllowed":
			sb.DeniedPaths = append(sb.DeniedPaths, SandboxDenied{Path: p, Status: "denied"}, SandboxDenied{Path: p, Status: "allowed"})
		case "observedAbsent":
			sb.DeniedPaths = append(sb.DeniedPaths, SandboxDenied{Path: p, Status: DeniedObservedAbsent})
		default:
			bad(k)
		}
	}
	switch v["extra"] {
	case "none":
	case "allowed":
		sb.DeniedPaths = append(sb.DeniedPaths, SandboxDenied{Path: "/private/tmp/cilock-formal-extra", Status: "allowed"})
	default:
		bad("extra")
	}
	lb.Sandbox = sb

	// B5 egress and B9 coverage.
	lb.Egress.Mode = v["egress"]
	lb.Launch.UIDExclusive = v["uidExclusive"] == "true"
	lb.Coverage = CoverageV5{LaterImages: v["laterImages"], SameUIDOutsideUnit: v["sameUID"], Descendants: v["descendants"]}

	// B5's descent row: the launch-privilege statement's root_pid, the
	// process the observer spawned, named against this case's job.
	switch v["rootPid"] {
	case "agent":
		c.lp.RootPID = int64(lb.Session.Job.AgentPID)
	case "job":
		c.lp.RootPID = int64(lb.Session.Job.PID)
	case "other":
		c.lp.RootPID = 4244
	case "0":
		c.lp.RootPID = 0
	default:
		bad("rootPid")
	}
	// B5's exec-chain row: root_execs, on root_pid, against the agent image
	// the receipt pins (the base's, testAgentCDHash, when agentCDHash is ok).
	a, other := testAgentCDHash, hex40("9")
	row := func(cd string) PrivilegeExec { return PrivilegeExec{PID: c.lp.RootPID, CDHash: cd} }
	launcher := []PrivilegeExec{row(testSandboxExecCDHash), row(testShimCDHash)}
	c.lp.RootExecsOmitted = 0
	switch v["execChain"] {
	case "ok":
		c.lp.RootExecs = append(launcher, row(a))
	case "spawnRow":
		c.lp.RootExecs = append([]PrivilegeExec{row(testShimCDHash)}, append(launcher, row(a))...)
	case "none":
		c.lp.RootExecs = []PrivilegeExec{}
	case "after":
		c.lp.RootExecs = append(launcher, row(a), row(other))
	case "twice":
		c.lp.RootExecs = append(launcher, row(a), row(a))
	case "omitted":
		c.lp.RootExecs, c.lp.RootExecsOmitted = append(launcher, row(a)), 1
	case "long":
		c.lp.RootExecs = append([]PrivilegeExec{row(testShimCDHash)}, append(launcher, row(other), row(a))...)
	case "interposer": // an unpublished image (say /bin/sh) where sandbox-exec belongs, which execs the real shim
		c.lp.RootExecs = []PrivilegeExec{row(other), row(testShimCDHash), row(a)}
	case "unknownShim":
		c.lp.RootExecs = []PrivilegeExec{row(testSandboxExecCDHash), row(other), row(a)}
	case "unpublished": // an honest chain, under a policy that publishes no launcher
		c.lp.RootExecs = append(launcher, row(a))
		c.p.PublishedShimCDHashes, c.p.PublishedSandboxExecCDHashes = nil, nil
	default:
		bad("execChain")
	}

	c.sign(t)
	if gone := formalV5Absent(agentAbsent, v["agentCDHash"] == "absent"); len(gone) > 0 {
		// An absent member, not a zero: delete it from the signed predicate.
		var m map[string]any
		if err := json.Unmarshal(mustJSON(t, c.lb), &m); err != nil {
			t.Fatal(err)
		}
		job := m["session"].(map[string]any)["job"].(map[string]any)
		for _, member := range gone {
			if _, ok := job[member]; !ok {
				t.Fatalf("LaunchdJob does not marshal %s", member)
			}
			delete(job, member)
		}
		c.st.Predicate = mustJSON(t, m)
		c.in.Receipt.Envelope = signPayload(t, "nodeevidence-test-node", mustJSON(t, c.st))
	}
	return c
}

// formalV5Absent names the session.job members a case deletes.
func formalV5Absent(agentPid, agentCDHash bool) []string {
	var gone []string
	if agentPid {
		gone = append(gone, "agent_pid")
	}
	if agentCDHash {
		gone = append(gone, "agent_cdhash")
	}
	return gone
}
