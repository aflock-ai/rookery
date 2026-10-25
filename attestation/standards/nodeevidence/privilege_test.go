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
	"crypto"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
)

// examplePrivilege is the measured clean `sh` run (design section 2).
func examplePrivilege() LaunchPrivilege {
	return LaunchPrivilege{
		LaunchID: "0e9d6b1c-4a0f-4c2e-9a51-6f1d2c3b4a50", ReceiptGitoid: "gitoid:blob:sha256:" + hex64("a"),
		Status:    StatusObserved,
		Observer:  PrivilegeObserver{Client: ObserverClientDescendants, Version: "0.1.0", CDHash: strings.Repeat("c", 40), Signing: ObserverSigningDeveloperID},
		Events:    PrivilegeEvents{Total: 18, Exec: 6, Fork: 6, Exit: 6},
		Seq:       PrivilegeSeq{MinMessageVersion: 11},
		Changes:   []PrivilegeChange{},
		RootPID:   testAgentPID, // the observer spawned the shim, which became the agent
		RootExecs: []PrivilegeExec{},
	}
}

// The cdhashes of the box's launcher images in a test exec chain.
var (
	testShimCDHash        = strings.Repeat("5", 40)
	testSandboxExecCDHash = strings.Repeat("6", 40)
)

func hex40(c string) string { return strings.Repeat(c, 40) }

// boxChain is an honest box root's exec chain, as ES reports it without a
// row for the shim's own posix_spawn: sandbox-exec, the resumed shim, the
// agent (macos-es-observer.md section 13.3).
func boxChain(agent string) []PrivilegeExec {
	return []PrivilegeExec{{PID: testAgentPID, CDHash: testSandboxExecCDHash}, {PID: testAgentPID, CDHash: testShimCDHash},
		{PID: testAgentPID, CDHash: agent}}
}

func TestPrivilegeSchema(t *testing.T) {
	s := compile(t, PrivilegeSchema())
	set := func(path string, v any) func(map[string]any) {
		return func(m map[string]any) {
			keys := strings.Split(path, ".")
			for _, k := range keys[:len(keys)-1] {
				m = m[k].(map[string]any)
			}
			m[keys[len(keys)-1]] = v
		}
	}
	unavailable := func(m map[string]any) {
		lp := LaunchPrivilege{LaunchID: examplePrivilege().LaunchID, ReceiptGitoid: examplePrivilege().ReceiptGitoid,
			Status: StatusUnavailable, Observer: PrivilegeObserver{Client: ObserverClientDescendants}, Changes: []PrivilegeChange{},
			RootExecs: []PrivilegeExec{}}
		for k := range m {
			delete(m, k)
		}
		for k, v := range asMap(t, lp) {
			m[k] = v
		}
	}
	row := map[string]any{"kind": "creds", "pid": 79455, "pidversion": 30052746, "ruid": 501, "euid": 0, "rgid": 20, "egid": 20}
	cases := []struct {
		name string
		mut  func(map[string]any)
		ok   bool
	}{
		{"example", func(map[string]any) {}, true},
		{"a change row", func(m map[string]any) { set("changes", []any{row})(m); set("privilege_changes", 1)(m) }, true},
		{"unavailable with zero counts", unavailable, true},
		{"unavailable but counts events", func(m map[string]any) { unavailable(m); set("events.exec", 1)(m) }, false},
		{"unavailable but claims no loss accounting zero", func(m map[string]any) { unavailable(m); set("seq.dropped", 3)(m) }, false},
		{"unavailable but carries a row", func(m map[string]any) { unavailable(m); set("changes", []any{row})(m) }, false},
		{"observed without the observer's cdhash", set("observer.cdhash", ""), false},
		{"observed without the observer's version", set("observer.version", ""), false},
		{"cdhash not hex", set("observer.cdhash", strings.Repeat("C", 40)), false},
		{"version carries agent bytes", set("observer.version", "0.1.0; rm -rf"), false},
		{"another client", set("observer.client", "system-extension"), false},
		{"observed without the observer's signing class", set("observer.signing", ""), false},
		{"a signing class outside the enum", set("observer.signing", "ad-hoc"), false},
		{"no signing member", func(m map[string]any) { delete(m["observer"].(map[string]any), "signing") }, false},
		{"unknown status", set("status", "partial"), false},
		{"a row carries a path", set("changes", []any{func() map[string]any {
			r := map[string]any{"path": "/bin/ps"}
			for k, v := range row {
				r[k] = v
			}
			return r
		}()}), false},
		{"a kind outside the closed set", set("changes", []any{map[string]any{"kind": "/bin/ps", "pid": 1, "pidversion": 1, "ruid": 1, "euid": 1, "rgid": 1, "egid": 1}}), false},
		{"rows past the cap", set("changes", func() []any {
			out := make([]any, MaxPrivilegeChanges+1)
			for i := range out {
				out[i] = row
			}
			return out
		}()), false},
		{"negative count", set("seq.dropped", -1), false},
		{"receipt named by a bare digest", set("receipt_gitoid", hex64("a")), false},
		{"extra member", set("note", "x"), false},
		{"observed without the root the observer spawned", set("root_pid", 0), false},
		{"unavailable but names a root", func(m map[string]any) { unavailable(m); set("root_pid", 7)(m) }, false},
		{"no root_pid member", func(m map[string]any) { delete(m, "root_pid") }, false},
		{"missing member", func(m map[string]any) { delete(m["seq"].(map[string]any), "dropped") }, false},
	}
	for _, c := range cases {
		m := asMap(t, examplePrivilege())
		c.mut(m)
		err := s.Validate(m)
		if (err == nil) != c.ok {
			t.Errorf("%s: valid=%v, want %v (%v)", c.name, err == nil, c.ok, err)
		}
	}
}

// Each case is a run an attacker inside the box could produce, or a broken
// observer could report; only the clean run and benign set-id calls pass.
func TestPrivilegeFailures(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*LaunchPrivilege)
		pass bool
	}{
		{"clean run", func(*LaunchPrivilege) {}, true},
		// Measured: setuid(own) and the gid trio, then setuid(0) failing EPERM,
		// arrive as 7 set-id events with ids unchanged. Counted, not a change.
		{"failed setuid(0) is counted, not a change", func(lp *LaunchPrivilege) { lp.Events.SetID, lp.Events.Total = 7, 25 }, true},
		{"setuid image ran (measured /bin/ps)", func(lp *LaunchPrivilege) {
			lp.PrivilegeChanges = 1
			lp.Changes = []PrivilegeChange{{Kind: "creds", PID: 79455, PIDVersion: 30052746, RUID: 501, RGID: 20, EGID: 20}}
		}, false},
		{"changes past the cap, counted exactly", func(lp *LaunchPrivilege) { lp.PrivilegeChanges, lp.ChangesOmitted = 100, 100 }, false},
		{"rows do not add up to the count", func(lp *LaunchPrivilege) { lp.ChangesOmitted = 3 }, false},
		{"a huge omitted count cannot wrap", func(lp *LaunchPrivilege) { lp.PrivilegeChanges, lp.ChangesOmitted = 0, ^uint64(0) }, false},
		{"events dropped", func(lp *LaunchPrivilege) { lp.Seq.Dropped = 1 }, false},
		{"a sequence gap", func(lp *LaunchPrivilege) { lp.Seq.Gaps = 1 }, false},
		{"stream joined late", func(lp *LaunchPrivilege) { lp.Seq.FirstGlobal = 12 }, false},
		{"messages too old to carry a sequence", func(lp *LaunchPrivilege) { lp.Seq.MinMessageVersion = 3 }, false},
		{"a descendant outlived the root", func(lp *LaunchPrivilege) { lp.Outlived = 1 }, false},
		{"the live set overflowed", func(lp *LaunchPrivilege) { lp.LiveOverflow = true }, false},
		{"nothing exec'd", func(lp *LaunchPrivilege) { lp.Events.Exec = 0 }, false},
		{"nothing forked", func(lp *LaunchPrivilege) { lp.Events.Fork = 0 }, false},
		{"total below its parts", func(lp *LaunchPrivilege) { lp.Events.Total = 5 }, false},
		{"observer unavailable", func(lp *LaunchPrivilege) { lp.Status = StatusUnavailable }, false},
		{"report failed to parse", func(lp *LaunchPrivilege) { lp.Status = StatusFailed }, false},
		{"status absent", func(lp *LaunchPrivilege) { lp.Status = "" }, false},
		{"another client form", func(lp *LaunchPrivilege) { lp.Observer.Client = "system-extension" }, false},
		{"no cdhash the node read", func(lp *LaunchPrivilege) { lp.Observer.CDHash = "" }, false},
		{"no observer version", func(lp *LaunchPrivilege) { lp.Observer.Version = "" }, false},
		{"no signing class the node read", func(lp *LaunchPrivilege) { lp.Observer.Signing = "" }, false},
		{"a signing class outside the enum", func(lp *LaunchPrivilege) { lp.Observer.Signing = "apple-distribution" }, false},
		// PrivilegeFailures reads the predicate alone; whether a policy
		// credits a development observer is B5's (checkObserverSigning).
		{"a development observer", func(lp *LaunchPrivilege) { lp.Observer.Signing = ObserverSigningDevelopment }, true},
		{"agent bytes in the observer version", func(lp *LaunchPrivilege) { lp.Observer.Version = "0.1.0; /bin/ps" }, false},
	}
	for _, c := range cases {
		lp := examplePrivilege()
		c.mut(&lp)
		got := PrivilegeFailures(lp)
		if (len(got) == 0) != c.pass {
			t.Errorf("%s: failures %q, want pass=%v", c.name, got, c.pass)
		}
	}
}

// seatbelt is a launch-boundary/v5 receipt (newDarwin) and the
// launch-privilege statement the node would sign for it.
func seatbelt(t *testing.T) (Inputs, Policy, intoto.Statement, LaunchPrivilege) {
	t.Helper()
	c := newDarwin(t)
	return c.in, c.p, c.ps, c.lp
}

func signPrivilege(t *testing.T, label string, st intoto.Statement, pred any) dsse.Envelope {
	t.Helper()
	st.Predicate = mustJSON(t, pred)
	return signPayload(t, label, mustJSON(t, st))
}

func signPayload(t *testing.T, label string, payload []byte) dsse.Envelope {
	t.Helper()
	signer := cryptoutil.NewECDSASigner(testKey(t, label), crypto.SHA256)
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload), dsse.SignWithSigners(signer))
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// aliased signs the statement with old replaced by repl in its bytes: a
// member spelled twice, or in another case, that encoding/json would fold
// into one field while another parser reads the other spelling.
func aliased(t *testing.T, st intoto.Statement, lp LaunchPrivilege, old, repl string) dsse.Envelope {
	t.Helper()
	st.Predicate = mustJSON(t, lp)
	b := mustJSON(t, st)
	if !bytes.Contains(b, []byte(old)) {
		t.Fatalf("%s is not in %s", old, b)
	}
	return signPayload(t, "nodeevidence-test-node", bytes.Replace(b, []byte(old), []byte(repl), 1))
}

func readbackFailures(r Result) []string {
	var out []string
	for _, f := range r.Failed {
		if f.Check == CheckReadback {
			out = append(out, f.Reason)
		}
	}
	return out
}

// A seatbelt receipt is still refused at B4 until receipt v5 carries the
// kind, so these cases read B5 alone.
func TestVerifyB5ReadsTheLaunchPrivilegeStatement(t *testing.T) {
	in, p, _, _ := seatbelt(t)
	r := Verify(in, p)
	if got := readbackFailures(r); len(got) != 0 {
		t.Fatalf("an observed clean run failed B5: %q", got)
	}
}

func TestVerifyB5RefusesTheLaunchPrivilegeStatement(t *testing.T) {
	cases := map[string]func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege){
		"no statement (observer never reported)": func(_ *testing.T, in *Inputs, _ intoto.Statement, _ LaunchPrivilege) { in.Privilege = nil },
		"two statements for one launch": func(_ *testing.T, in *Inputs, _ intoto.Statement, _ LaunchPrivilege) {
			in.Privilege = append(in.Privilege, in.Privilege[0])
		},
		"bound to a different receipt": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			if lp.ReceiptGitoid = gitoidPrefix + hex64("d"); lp.ReceiptGitoid == gitoidPrefix+in.Receipt.Gitoid {
				t.Fatal("the fixture's receipt gitoid is the one this case means to differ from")
			}
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"for another launch": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.LaunchID = "11111111-2222-3333-4444-555555555555"
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"signed by another key": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-other", st, lp)
		},
		"signature tampered": func(_ *testing.T, in *Inputs, _ intoto.Statement, _ LaunchPrivilege) {
			in.Privilege[0].Signatures[0].Signature[3] ^= 0xff
		},
		"another session's statement": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			st.Subject = slices.Clone(st.Subject)
			for i := range st.Subject {
				if st.Subject[i].Name == SubjectSessionKey {
					st.Subject[i] = intoto.Subject{Name: SubjectSessionKey, Digest: map[string]string{"sha256": hex64("5")}}
				}
			}
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"a subject named twice": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			st.Subject = append(slices.Clone(st.Subject), st.Subject[0])
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"another predicate type": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			st.PredicateType = EgressLogPredicateType
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"the receipt itself offered as the statement": func(_ *testing.T, in *Inputs, _ intoto.Statement, _ LaunchPrivilege) {
			in.Privilege[0] = in.Receipt.Envelope
		},
		"a descendant outlived the run": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.Outlived = 1
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"an observed statement with no observer version": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.Observer.Version = ""
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"events dropped": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.Seq.Dropped = 2
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"a setuid image changed euid": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.PrivilegeChanges, lp.ChangesOmitted = 1, 1
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		// The descent row (macos-es-observer.md section 13.3): the agent pid
		// must be the process the observer, the job's pid, spawned. v5lean's
		// counterexample: job.pid 4242, agent_pid 4243, and the observer's
		// root is some other process.
		"agent pid not under the job": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.RootPID = testAgentPID + 1
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"the observer's root is the job itself": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.RootPID = testAgentPID - 1
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		// The exec-chain row (V5-30): the agent pid ran agent_cdhash last,
		// once, after the launcher, and nothing after it.
		"no exec chain": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.RootExecs = []PrivilegeExec{}
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"an image after the agent": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.RootExecs = append(lp.RootExecs, PrivilegeExec{PID: testAgentPID, CDHash: hex40("9")})
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"the agent exec'd twice": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.RootExecs = append(lp.RootExecs[:len(lp.RootExecs):len(lp.RootExecs)], lp.RootExecs[len(lp.RootExecs)-1])
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"an image between the launcher and the agent": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			x := lp.RootExecs
			lp.RootExecs = []PrivilegeExec{{PID: testAgentPID, CDHash: testShimCDHash}, x[0], x[1], {PID: testAgentPID, CDHash: hex40("9")}, x[2]}
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"an interposer before the shim": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.RootExecs[0].CDHash = hex40("9") // e.g. /bin/sh, which then execs the real shim
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"an unpublished shim": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.RootExecs[1].CDHash = hex40("9")
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"an unpublished spawn row": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.RootExecs = append([]PrivilegeExec{{PID: testAgentPID, CDHash: hex40("9")}}, lp.RootExecs...)
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"the agent only": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.RootExecs = lp.RootExecs[2:]
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"exec rows omitted": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.RootExecsOmitted = 1
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"an exec row on another pid": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.RootExecs[0].PID = testAgentPID + 1
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"more exec rows than exec events": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.Events.Exec, lp.Events.Total = 2, lp.Events.Total-lp.Events.Exec+2
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		"a v3 statement, which names no exec chain": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			st.PredicateType = PrivilegePredicateTypeV3
			m := asMap(t, lp)
			delete(m, "root_execs")
			delete(m, "root_execs_omitted")
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, m)
		},
		"a v2 statement, which names no root": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			st.PredicateType = PrivilegePredicateTypeV2
			m := asMap(t, lp)
			delete(m, "root_pid")
			delete(m, "root_execs")
			delete(m, "root_execs_omitted")
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, m)
		},
		"observer unavailable": func(t *testing.T, in *Inputs, st intoto.Statement, _ LaunchPrivilege) {
			lp := LaunchPrivilege{LaunchID: examplePrivilege().LaunchID, Status: StatusUnavailable, Changes: []PrivilegeChange{}, RootExecs: []PrivilegeExec{}}
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		},
		// A missing count must not decode as "0 dropped".
		"dropped count absent": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			m := asMap(t, lp)
			delete(m["seq"].(map[string]any), "dropped")
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, m)
		},
		"a row carries the path": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			m := asMap(t, lp)
			m["path"] = "/bin/ps"
			in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, m)
		},
		// encoding/json matches member names without case and keeps the last
		// duplicate, so each of these would decode as "0 dropped" (Codex on #14789).
		"dropped aliased in another case": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			in.Privilege[0] = aliased(t, st, lp, `"dropped":0`, `"dropped":1,"DROPPED":0`)
		},
		"dropped spelled twice": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			in.Privilege[0] = aliased(t, st, lp, `"dropped":0`, `"dropped":1,"dropped":0`)
		},
		"a top-level count aliased": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			in.Privilege[0] = aliased(t, st, lp, `"outlived":0`, `"outlived":1,"Outlived":0`)
		},
		"a change row's kind aliased": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			lp.PrivilegeChanges, lp.Changes = 1, []PrivilegeChange{{Kind: "creds", PID: 7}}
			in.Privilege[0] = aliased(t, st, lp, `"kind":"creds"`, `"kind":"creds","KIND":"exec"`)
		},
		"the predicate type aliased": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			in.Privilege[0] = aliased(t, st, lp, `"predicateType":"`+PrivilegePredicateType+`"`,
				`"predicateType":"`+EgressLogPredicateType+`","PredicateType":"`+PrivilegePredicateType+`"`)
		},
		"the predicate aliased": func(t *testing.T, in *Inputs, st intoto.Statement, lp LaunchPrivilege) {
			dirty := lp
			dirty.Seq.Dropped = 9
			in.Privilege[0] = aliased(t, st, lp, `"predicate":{`, `"predicate":`+string(mustJSON(t, dirty))+`,"Predicate":{`)
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			in, p, st, lp := seatbelt(t)
			mut(t, &in, st, lp)
			if got := readbackFailures(Verify(in, p)); len(got) == 0 {
				t.Fatal("B5 passed")
			}
		})
	}
}

// The statement replaces only no_new_privs, and only on a seatbelt profile:
// a systemd unit still needs the kernel bit, whatever statement rides along.
func TestVerifyB5LinuxPathUnchanged(t *testing.T) {
	in, p := valid(t)
	st, lb := openStatement(t, in)
	lb.Readback = slices.DeleteFunc(lb.Readback, func(x Fact) bool { return x.Fact == FactNoNewPrivs })
	resign(t, &in, st, lb)
	_, _, ps, lp := seatbelt(t)
	lp.LaunchID, lp.ReceiptGitoid = lb.Launch.ID, gitoidPrefix+in.Receipt.Gitoid
	in.Privilege = []dsse.Envelope{signPrivilege(t, "nodeevidence-test-node", ps, lp)}
	got := readbackFailures(Verify(in, p))
	if !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, FactNoNewPrivs) }) {
		t.Fatalf("a systemd unit without no_new_privs passed B5 on a launch-privilege statement: %q", got)
	}
}

// A v2 statement still decodes, exactly as v2, with no root: so it can never
// pass the descent row, and a v2 statement carrying root_pid is refused.
func TestDecodePrivilegeV2HasNoRoot(t *testing.T) {
	m := asMap(t, examplePrivilege())
	delete(m, "root_pid")
	delete(m, "root_execs")
	delete(m, "root_execs_omitted")
	got, err := decodePrivilegeV2(json.RawMessage(mustJSON(t, m)))
	if err != nil {
		t.Fatal(err)
	}
	if got.RootPID != 0 || got.Observer.Signing != ObserverSigningDeveloperID {
		t.Fatalf("decoded %+v", got)
	}
	if _, err := decodePrivilegeV2(json.RawMessage(mustJSON(t, examplePrivilege()))); err == nil {
		t.Fatal("a v2 statement with a root_pid member decoded")
	}
}

// A v3 statement still decodes, exactly as v3, with its root and no exec
// chain: so it can never pass the exec-chain row, and a v3 statement
// carrying a chain is refused.
func TestDecodePrivilegeV3HasNoChain(t *testing.T) {
	lp := examplePrivilege()
	lp.RootExecs = boxChain(testAgentCDHash)
	m := asMap(t, lp)
	delete(m, "root_execs")
	delete(m, "root_execs_omitted")
	got, err := decodePrivilegeV3(json.RawMessage(mustJSON(t, m)))
	if err != nil {
		t.Fatal(err)
	}
	if got.RootPID != testAgentPID || got.RootExecs != nil {
		t.Fatalf("decoded %+v", got)
	}
	if _, err := decodePrivilegeV3(json.RawMessage(mustJSON(t, lp))); err == nil {
		t.Fatal("a v3 statement with root_execs decoded")
	}
}

// The chain is read from its end: whether ES reports the shim's own
// posix_spawn as a first row (unmeasured until an ES-entitled observer runs,
// 5e part 3), an honest box's chain passes.
func TestVerifyB5TakesTheChainWithOrWithoutTheSpawnRow(t *testing.T) {
	for name, chain := range map[string][]PrivilegeExec{
		"sandbox-exec, shim, agent": boxChain(testAgentCDHash),
		"shim, sandbox-exec, shim, agent": append([]PrivilegeExec{{PID: testAgentPID, CDHash: testShimCDHash}},
			boxChain(testAgentCDHash)...),
	} {
		in, p, st, lp := seatbelt(t)
		lp.RootExecs = chain
		in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
		if got := readbackFailures(Verify(in, p)); len(got) != 0 {
			t.Fatalf("%s: B5 failed: %q", name, got)
		}
	}
}

// A verifier that publishes no launcher image credits no Mac's exec chain,
// however honest it looks: the shipped policy pins none yet.
func TestVerifyB5CreditsNoChainWithoutPublishedLaunchers(t *testing.T) {
	for name, edit := range map[string]func(*Policy){
		"no shim":         func(p *Policy) { p.PublishedShimCDHashes = nil },
		"no sandbox-exec": func(p *Policy) { p.PublishedSandboxExecCDHashes = nil },
	} {
		in, p, _, _ := seatbelt(t)
		edit(&p)
		if got := readbackFailures(Verify(in, p)); !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "not a published") }) {
			t.Fatalf("%s: want the launcher refused, got %q", name, got)
		}
	}
}

// The exec-chain refusal names the image the receipt pins.
func TestVerifyB5NamesTheExecChainRow(t *testing.T) {
	in, p, st, lp := seatbelt(t)
	lp.RootExecs[2].CDHash = hex40("9")
	in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
	got := readbackFailures(Verify(in, p))
	if !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "does not end in agent_cdhash "+testAgentCDHash) }) {
		t.Fatalf("want the exec-chain row, got %q", got)
	}
}

func TestDecodePrivilegeRoundTrips(t *testing.T) {
	lp := examplePrivilege()
	got, err := decodePrivilege(json.RawMessage(mustJSON(t, lp)))
	if err != nil {
		t.Fatal(err)
	}
	if string(mustJSON(t, got)) != string(mustJSON(t, lp)) {
		t.Fatalf("decoded %+v, want %+v", got, lp)
	}
}

// The descent refusal names itself, so a policy reader sees why.
func TestVerifyB5NamesTheDescentRow(t *testing.T) {
	in, p, st, lp := seatbelt(t)
	lp.RootPID = testAgentPID + 1
	in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", st, lp)
	got := readbackFailures(Verify(in, p))
	if !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "agent pid not under the job") }) {
		t.Fatalf("want the descent row, got %q", got)
	}
}
