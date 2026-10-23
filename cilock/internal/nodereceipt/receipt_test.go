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

package nodereceipt

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/stretchr/testify/require"
)

func key(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	require.NoError(t, err)
	return k
}

func fixture(t *testing.T, session crypto.PublicKey) Launch {
	t.Helper()
	p := nodeevidence.Profile{Kind: "systemd-unit", Unit: "cilock-agent@agent1.service",
		TemplateSHA256: strings.Repeat("a", 64), Dropins: []nodeevidence.Dropin{{
			Path: "/etc/systemd/system/cilock-agent@agent1.service.d/10-agent.conf", SHA256: strings.Repeat("b", 64),
			Directives: []nodeevidence.Directive{{Section: "Service", Key: "User", Value: "agent1"}}}}}
	var err error
	p.BoundarySHA256, err = nodeevidence.BoundaryDigest(p)
	require.NoError(t, err)
	return Launch{
		ID:        "0b4f8f2e-3c1a-4d6e-9f00-123456789abc",
		StartedAt: time.Date(2026, 10, 18, 20, 0, 0, 999_000_000, time.FixedZone("CDT", -5*3600)),
		Host:      nodeevidence.Host{Kernel: "6.8.0", Systemd: "255.4", Polkit: "124"},
		Profile:   p, UID: 1500, Argv: []string{"/usr/bin/claude", "-p", "x"},
		Hello: nodeevidence.Hello{Type: nodeevidence.MsgHello, AgentExeSHA256: strings.Repeat("c", 64),
			CilockExeSHA256: strings.Repeat("d", 64), EnvNamesSHA256: strings.Repeat("e", 64),
			Interpreters: []nodeevidence.InterpreterDigest{}},
		SessionKey: session,
		Cgroup:     "/system.slice/system-cilock\\x2dagent.slice/cilock-agent@agent1.service", MainPID: 4242,
		Readback:           []nodeevidence.Fact{{Fact: "no_new_privs", Value: "1", Status: "observed", Source: "node:/proc/status"}},
		Denied:             []nodeevidence.DeniedPath{{Path: "/run/user", Kind: "session", Status: "inaccessible", Source: "node:/proc/mountinfo"}},
		SameUIDOutsideUnit: "none-at-launch",
		Principal:          testPrincipal,
	}
}

const testPrincipal = "spiffe://agents.testifysec.dev/tenant/9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a/agent/1d2c3b4a-5f6e-4d7c-8b9a-0a1b2c3d4e5f"

type parsed struct {
	intoto.Statement
	Pred nodeevidence.LaunchBoundaryV6
}

func parse(t *testing.T, b []byte) parsed {
	t.Helper()
	var p parsed
	require.NoError(t, json.Unmarshal(b, &p.Statement))
	dec := json.NewDecoder(strings.NewReader(string(p.Predicate)))
	dec.DisallowUnknownFields()
	require.NoError(t, dec.Decode(&p.Pred))
	return p
}

// The statement binds the session-key subject to the key the shim sent and
// nothing else (B7), the node-key subject to the signing key, and copies the
// shim's measurements under the source that took them.
func TestStatementBindsTheHelloKeyAndTheNodeKey(t *testing.T) {
	session, node := key(t, elliptic.P256()), key(t, elliptic.P256())
	l := fixture(t, &session.PublicKey)
	b, err := Statement(l, &node.PublicKey)
	require.NoError(t, err)
	p := parse(t, b)
	sessionSHA, _ := nodeevidence.SPKIDigest(&session.PublicKey)
	nodeSHA, _ := nodeevidence.SPKIDigest(&node.PublicKey)
	require.Equal(t, intoto.StatementTypeV1, p.Type)
	require.Equal(t, nodeevidence.BoundaryV6PredicateType, p.PredicateType)
	require.ElementsMatch(t, []intoto.Subject{
		{Name: nodeevidence.SubjectNodeKey, Digest: map[string]string{"sha256": nodeSHA}},
		{Name: nodeevidence.SubjectSessionKey, Digest: map[string]string{"sha256": sessionSHA}},
	}, p.Subject)
	require.Equal(t, sessionSHA, p.Pred.Session.KeySHA256)
	require.Equal(t, nodeevidence.KeyCustodyNodeMemory, p.Pred.Session.KeyCustody)
	require.Equal(t, testPrincipal, p.Pred.Session.Principal)
	require.Equal(t, time.Date(2026, 10, 19, 1, 0, 0, 0, time.UTC), p.Pred.Launch.StartedAt, "UTC, truncated down to the second")
	require.Nil(t, p.Pred.Launch.EndedAt)
	require.True(t, p.Pred.Launch.UIDExclusive)
	require.Equal(t, l.Profile, p.Pred.Profile)
	require.Equal(t, nodeevidence.Measured{SHA256: strings.Repeat("c", 64), Source: nodeevidence.SourceShimMeasured}, p.Pred.Agent.Exe)
	require.Equal(t, nodeevidence.Measured{SHA256: strings.Repeat("d", 64), Source: nodeevidence.SourceShimMeasured}, p.Pred.Agent.CilockExe)
	require.Equal(t, []nodeevidence.Interpreter{}, p.Pred.Agent.Interpreters, "a native binary records [] not null")
	require.Contains(t, string(p.Predicate), `"interpreters":[]`)
	argv, _ := nodeevidence.ArgvDigest(l.Argv)
	require.Equal(t, argv, p.Pred.Agent.ArgvSHA256)
	require.Equal(t, "none", p.Pred.Egress.Mode)

	other := key(t, elliptic.P256())
	l.SessionKey = &other.PublicKey
	b2, err := Statement(l, &node.PublicKey)
	require.NoError(t, err)
	require.NotEqual(t, sessionSHA, parse(t, b2).Pred.Session.KeySHA256)
}

// The #! chain is copied from the hello in exec order, every entry with the
// one v2 source; reordering the hello's chain reorders the receipt's.
func TestStatementCarriesTheInterpreterChainInOrder(t *testing.T) {
	session, node := key(t, elliptic.P256()), key(t, elliptic.P256())
	l := fixture(t, &session.PublicKey)
	l.Hello.Interpreters = []nodeevidence.InterpreterDigest{
		{Path: "/usr/bin/env", SHA256: strings.Repeat("1", 64)},
		{Path: "/usr/local/bin/node", SHA256: strings.Repeat("2", 64)},
	}
	b, err := Statement(l, &node.PublicKey)
	require.NoError(t, err)
	require.Equal(t, []nodeevidence.Interpreter{
		{Path: "/usr/bin/env", SHA256: strings.Repeat("1", 64), Source: nodeevidence.SourceShimMeasured},
		{Path: "/usr/local/bin/node", SHA256: strings.Repeat("2", 64), Source: nodeevidence.SourceShimMeasured},
	}, parse(t, b).Pred.Agent.Interpreters)
}

// A node that read no mount table says so: status unavailable, no digests,
// empty lists, the session's pid. Never an absent member, never a zero pid.
func TestStatementWithoutMountsSaysUnavailable(t *testing.T) {
	session, node := key(t, elliptic.P256()), key(t, elliptic.P256())
	b, err := Statement(fixture(t, &session.PublicKey), &node.PublicKey)
	require.NoError(t, err)
	p := parse(t, b)
	require.Equal(t, nodeevidence.MountsV6{Status: "unavailable", Source: "node:/proc/mountinfo", PID: 4242,
		Agent: []nodeevidence.AgentMountV6{}, HostCover: []nodeevidence.HostMount{}, DeniedReal: []nodeevidence.DeniedReal{}, HostDevs: []string{}}, p.Pred.Mounts)
	require.Contains(t, string(p.Predicate), `"mounts":{"status":"unavailable","source":"node:/proc/mountinfo","pid":4242,"agent_sha256":"","host_sha256":"","agent":[],"host_cover":[],"denied_real":[],"host_devs":[]}`)
}

// An observed table is carried as given, and nil lists in it are written as [].
func TestStatementCarriesAnObservedMountTable(t *testing.T) {
	session, node := key(t, elliptic.P256()), key(t, elliptic.P256())
	l := fixture(t, &session.PublicKey)
	l.Mounts = &nodeevidence.MountsV6{Status: "observed", Source: "node:/proc/mountinfo", PID: 4242,
		AgentSHA256: strings.Repeat("a", 64), HostSHA256: strings.Repeat("b", 64),
		Agent:    []nodeevidence.AgentMountV6{{ID: 313, Parent: 68, Dev: "259:1", Root: "/", Point: "/", FSType: "ext4"}},
		HostDevs: []string{"259:1"}}
	b, err := Statement(l, &node.PublicKey)
	require.NoError(t, err)
	p := parse(t, b)
	require.Equal(t, l.Mounts.Agent, p.Pred.Mounts.Agent)
	require.Equal(t, strings.Repeat("a", 64), p.Pred.Mounts.AgentSHA256)
	require.Contains(t, string(p.Predicate), `"host_cover":[],"denied_real":[]`)
}

// uid_exclusive is derived from coverage, never set apart from it (B9).
func TestUIDExclusiveFollowsCoverage(t *testing.T) {
	session, node := key(t, elliptic.P256()), key(t, elliptic.P256())
	for cov, want := range map[string]bool{"none-at-launch": true, "present": false, "unknown": false} {
		l := fixture(t, &session.PublicKey)
		l.SameUIDOutsideUnit = cov
		b, err := Statement(l, &node.PublicKey)
		require.NoError(t, err)
		p := parse(t, b)
		require.Equal(t, want, p.Pred.Launch.UIDExclusive, cov)
		require.Equal(t, cov, p.Pred.Coverage.SameUIDOutsideUnit)
	}
}

func TestStatementRefusesWhatItCannotStandBehind(t *testing.T) {
	session, node := key(t, elliptic.P256()), key(t, elliptic.P256())
	p384 := key(t, elliptic.P384())
	for name, mutate := range map[string]func(*Launch){
		"weakened profile under the old digest": func(l *Launch) { l.Profile.Dropins[0].Directives = nil },
		"profile digest edited":                 func(l *Launch) { l.Profile.BoundarySHA256 = strings.Repeat("f", 64) },
		"session key P-384":                     func(l *Launch) { l.SessionKey = &p384.PublicKey },
		"session key missing":                   func(l *Launch) { l.SessionKey = nil },
		"session key not ecdsa":                 func(l *Launch) { l.SessionKey = []byte("not a key") },
		"exe digest upper":                      func(l *Launch) { l.Hello.AgentExeSHA256 = strings.Repeat("C", 64) },
		"env digest short":                      func(l *Launch) { l.Hello.EnvNamesSHA256 = "abc" },
		"launch id upper":                       func(l *Launch) { l.ID = strings.ToUpper(l.ID) },
		"no start time":                         func(l *Launch) { l.StartedAt = time.Time{} },
		"no polkit version":                     func(l *Launch) { l.Host.Polkit = "" },
		"uid zero":                              func(l *Launch) { l.UID = 0 },
		"empty argv":                            func(l *Launch) { l.Argv = nil },
		"relative cgroup":                       func(l *Launch) { l.Cgroup = "system.slice" },
		"no main pid":                           func(l *Launch) { l.MainPID = 0 },
		"fact status":                           func(l *Launch) { l.Readback[0].Status = "maybe" },
		"fact source":                           func(l *Launch) { l.Readback[0].Source = "agent:/proc/status" },
		"denied status":                         func(l *Launch) { l.Denied[0].Status = "hidden" },
		"denied relative":                       func(l *Launch) { l.Denied[0].Path = "run/user" },
		"coverage unset":                        func(l *Launch) { l.SameUIDOutsideUnit = "" },
		"no principal":                          func(l *Launch) { l.Principal = "" },
		"principal a glob":                      func(l *Launch) { l.Principal = testPrincipal[:strings.LastIndex(testPrincipal, "/")+1] + "*" },
		"principal a user":                      func(l *Launch) { l.Principal = strings.Replace(testPrincipal, "/agent/", "/user/", 1) },
		"principal not spiffe":                  func(l *Launch) { l.Principal = strings.Replace(testPrincipal, "spiffe:", "https:", 1) },
		"mounts status": func(l *Launch) {
			l.Mounts = &nodeevidence.MountsV6{Status: "", Source: "node:/proc/mountinfo", PID: 4242}
		},
		"mounts source": func(l *Launch) { l.Mounts = &nodeevidence.MountsV6{Status: "failed", Source: "agent:/proc", PID: 4242} },
		"mounts other pid": func(l *Launch) {
			l.Mounts = &nodeevidence.MountsV6{Status: "failed", Source: "node:/proc/mountinfo", PID: 1}
		},
		"observed without digest": func(l *Launch) {
			l.Mounts = &nodeevidence.MountsV6{Status: "observed", Source: "node:/proc/mountinfo", PID: 4242, AgentSHA256: strings.Repeat("a", 64)}
		},
		// F1d: an observed table lists the host devs, no other table does.
		"observed without host devs": func(l *Launch) {
			l.Mounts = &nodeevidence.MountsV6{Status: "observed", Source: "node:/proc/mountinfo", PID: 4242,
				AgentSHA256: strings.Repeat("a", 64), HostSHA256: strings.Repeat("b", 64)}
		},
		"unread table with host devs": func(l *Launch) {
			l.Mounts = &nodeevidence.MountsV6{Status: "failed", Source: "node:/proc/mountinfo", PID: 4242, HostDevs: []string{"0:29"}}
		},
		"host devs over the cap": func(l *Launch) {
			l.Mounts = &nodeevidence.MountsV6{Status: "observed", Source: "node:/proc/mountinfo", PID: 4242,
				AgentSHA256: strings.Repeat("a", 64), HostSHA256: strings.Repeat("b", 64),
				HostDevs: make([]string, nodeevidence.MaxHostDevs+1)}
		},
		"mount table over the cap": func(l *Launch) {
			l.Mounts = &nodeevidence.MountsV6{Status: "observed", Source: "node:/proc/mountinfo", PID: 4242,
				AgentSHA256: strings.Repeat("a", 64), HostSHA256: strings.Repeat("b", 64),
				Agent: make([]nodeevidence.AgentMountV6, nodeevidence.MaxAgentMounts+1), HostDevs: []string{"259:1"}}
		},
		"interpreters absent": func(l *Launch) { l.Hello.Interpreters = nil },
		"interpreter relative": func(l *Launch) {
			l.Hello.Interpreters = []nodeevidence.InterpreterDigest{{Path: "usr/bin/env", SHA256: strings.Repeat("1", 64)}}
		},
		"interpreter digest upper": func(l *Launch) {
			l.Hello.Interpreters = []nodeevidence.InterpreterDigest{{Path: "/usr/bin/env", SHA256: strings.Repeat("A", 64)}}
		},
	} {
		l := fixture(t, &session.PublicKey)
		mutate(&l)
		_, err := Statement(l, &node.PublicKey)
		require.Error(t, err, name)
	}
	_, err := Statement(fixture(t, &session.PublicKey), &p384.PublicKey)
	require.Error(t, err, "node key P-384")
}

type failingTSA struct{}

func (failingTSA) Timestamp(context.Context, io.Reader) ([]byte, error) {
	return nil, errors.New("tsa down")
}

// A TSA that fails, or no TSA, is a refusal: nothing comes back to upload.
func TestSignRefusesWithoutATimestamp(t *testing.T) {
	node := key(t, elliptic.P256())
	s := cryptoutil.NewECDSASigner(node, crypto.SHA256)
	for name, ts := range map[string]timestamp.Timestamper{"tsa error": failingTSA{}, "no tsa": nil} {
		env, err := Sign(context.Background(), []byte(`{}`), s, ts)
		require.Error(t, err, name)
		require.Nil(t, env, name)
	}
}

func TestSignReturnsOneStampedSignatureOverTheStatement(t *testing.T) {
	session, node := key(t, elliptic.P256()), key(t, elliptic.P256())
	stmt, err := Statement(fixture(t, &session.PublicKey), &node.PublicKey)
	require.NoError(t, err)
	b, err := Sign(context.Background(), stmt, cryptoutil.NewECDSASigner(node, crypto.SHA256), timestamp.FakeTimestamper{T: time.Now()})
	require.NoError(t, err)
	var env dsse.Envelope
	require.NoError(t, json.Unmarshal(b, &env))
	require.Equal(t, intoto.PayloadType, env.PayloadType)
	require.Equal(t, stmt, env.Payload)
	require.Len(t, env.Signatures, 1)
	require.Len(t, env.Signatures[0].Timestamps, 1)
	_, err = env.Verify(dsse.VerifyWithVerifiers(cryptoutil.NewECDSAVerifier(&node.PublicKey, crypto.SHA256)))
	require.NoError(t, err)
}
