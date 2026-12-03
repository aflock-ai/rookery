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
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	invopop "github.com/invopop/jsonschema"
	"github.com/santhosh-tekuri/jsonschema/v5"
)

func hex64(c string) string { return strings.Repeat(c, 64) }

func ts(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func exampleProfile() Profile {
	return Profile{Kind: "systemd-unit", Unit: "cilock-agent@agent1.service", TemplateSHA256: hex64("3"),
		Dropins: []Dropin{{Path: "/etc/systemd/system/cilock-agent@agent1.service.d/10-agent.conf", SHA256: hex64("4"),
			Directives: []Directive{{"Service", "User", "agent1"}, {"Service", "WorkingDirectory", "/srv/a2cprobe/ws"}, {"Service", "ReadWritePaths", "/srv/a2cprobe/ws"}}}}}
}

// goldenBoundary is exampleProfile's boundary_sha256 as an independent RFC
// 8785 implementation (Python's sorted, compact json.dumps, which is
// byte-identical for ASCII keys) computed it.
const goldenBoundary = "54f778fbab80b8b1adf881cc0c1eef01020fa78ef57e74c89951d4583962c05b"

func exampleBoundary() LaunchBoundary {
	p := exampleProfile()
	p.BoundarySHA256 = goldenBoundary
	obs := func(f, v string) Fact { return Fact{f, v, StatusObserved, "node:/proc/status"} }
	return LaunchBoundary{
		Launch:  Launch{ID: "0e9d6b1c-4a0f-4c2e-9a51-6f1d2c3b4a50", StartedAt: ts("2026-10-20T11:00:00Z"), UIDExclusive: true},
		Host:    Host{"6.8.0-1015-aws", "255.4-1ubuntu8", "124-2ubuntu1"},
		Profile: p,
		Agent: Agent{UID: 1500, ArgvSHA256: hex64("5"), Exe: Measured{hex64("6"), "shim-measured"},
			CilockExe: Measured{hex64("7"), "shim-measured"}, EnvNamesSHA256: hex64("8"),
			Interpreters: []Interpreter{}},
		Session: Session{KeySHA256: hex64("2"), Cgroup: "/system.slice/cilock-agent@agent1.service", MainPID: 4242,
			KeyCustody: KeyCustodyNodeMemory, Principal: examplePrincipal},
		Readback: []Fact{obs(FactNoNewPrivs, "1"), obs(FactCapBnd, "0"), obs(FactCapEff, "0"), obs(FactCapAmb, "0"),
			obs(FactUID, "1500"), {FactNetnsDistinct, "true", StatusObserved, "node:/proc/net/dev"}},
		Denied:   []DeniedPath{{"/run/user", "session", "inaccessible", "node:/proc/mountinfo"}},
		Mounts:   exampleMounts(),
		Egress:   Egress{"none"},
		Coverage: Coverage{"not-covered", "none-at-launch", "cgroup"},
	}
}

// examplePrincipal is the agent principal the session leaf names: the
// registration's tenant and a fixed agent id.
const examplePrincipal = "spiffe://agents.testifysec.dev/tenant/9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a/agent/1d2c3b4a-5f6e-4d7c-8b9a-0a1b2c3d4e5f"

func exampleRegistration() NodeRegistration {
	attrs := KeyAttributes{FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, Sign: true}
	ak := attrs
	ak.Restricted = true
	return NodeRegistration{
		Node: RegisteredNode{"5b0c2f7e-8d1a-4e3b-b6c9-0a1b2c3d4e5f", "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a", "spiffe://platform.example/tenant/9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a/node/5d515fbe-033c-578b-849b-9dd31561ca9b"},
		Key:  NodeKey{"ecdsa-p256", "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+cu6utlQzoNh//PNG2T2H3TvKkOaoBbfgAvaPxqM800iwoWkNi73mNxFX/9z9KqdBwAdYpPjS0q15lNg864OFw==", hex64("1"), "000b" + hex64("a"), &attrs},
		AK:   &AttestationKey{Name: "000b" + hex64("b"), Attributes: ak},
		EK: &Endorsement{SPKISHA256: hex64("9"), Trust: "tenant-ekpub-allowlist", Comparand: "aws-ec2-api",
			ApprovedBy: &Approval{"3c2b1a09-8f7e-4d6c-a5b4-c3d2e1f0a9b8", "aal2", ts("2026-10-19T09:55:00Z")}},
		AttestationFormat: "TPM", ProofKeyBinding: "ATTESTED", Custody: "tpm-fixed",
		Challenge: Challenge{hex64("c"), ts("2026-10-19T10:00:00Z")},
		Valid:     Validity{ts("2026-10-19T10:00:00Z"), ts("2026-11-19T10:00:00Z")},
		MintedAt:  ts("2026-10-19T10:00:00Z"),
	}
}

func compile(t *testing.T, s *invopop.Schema) *jsonschema.Schema {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("s.json", bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	return c.MustCompile("s.json")
}

func asMap(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestSchemas: each example validates, and each mutation an attacker or a
// buggy producer could make is refused by the shape alone.
func TestSchemas(t *testing.T) {
	reg, bnd := compile(t, RegistrationSchema()), compile(t, BoundarySchema())
	set := func(path string, v any) func(map[string]any) {
		return func(m map[string]any) {
			keys := strings.Split(path, ".")
			for _, k := range keys[:len(keys)-1] {
				m = m[k].(map[string]any)
			}
			if v == nil {
				delete(m, keys[len(keys)-1])
				return
			}
			m[keys[len(keys)-1]] = v
		}
	}
	cases := []struct {
		name   string
		schema *jsonschema.Schema
		base   any
		mut    func(map[string]any)
		ok     bool
	}{
		{"registration example", reg, exampleRegistration(), func(map[string]any) {}, true},
		{"boundary example (ended_at null)", bnd, exampleBoundary(), func(map[string]any) {}, true},
		{"registration without approver (manufacturer chain)", reg, exampleRegistration(), set("ek.approved_by", nil), true},
		{"unknown member", reg, exampleRegistration(), set("extra", "x"), false},
		{"missing restricted bit", reg, exampleRegistration(), func(m map[string]any) {
			delete(m["key"].(map[string]any)["attributes"].(map[string]any), "restricted")
		}, false},
		{"upper-case digest", reg, exampleRegistration(), set("key.spki_sha256", strings.ToUpper(hex64("a"))), false},
		{"node key without its DER", reg, exampleRegistration(), set("key.spki_der_b64", nil), false},
		{"node key DER not base64", reg, exampleRegistration(), set("key.spki_der_b64", "MFkw EwYH"), false},
		{"unknown ek trust", reg, exampleRegistration(), set("ek.trust", "vendor-says-so"), false},
		{"aal1 approver", reg, exampleRegistration(), set("ek.approved_by.aal", "aal1"), false},
		{"agent uid 0", bnd, exampleBoundary(), set("agent.uid", 0), false},
		{"agent exe unmeasured", bnd, exampleBoundary(), set("agent.exe.sha256", ""), false},
		{"env node interpreter chain", bnd, exampleBoundary(), set("agent.interpreters", envNodeChain()), true},
		{"retired fexecve source", bnd, exampleBoundary(), set("agent.exe.source", "shim-fexecve"), false},
		{"retired node-proc-exe source", bnd, exampleBoundary(), set("agent.exe.source", "node-proc-exe"), false},
		{"interpreters absent", bnd, exampleBoundary(), set("agent.interpreters", nil), false},
		{"interpreters null", bnd, exampleBoundary(), func(m map[string]any) { m["agent"].(map[string]any)["interpreters"] = nil }, false},
		{"interpreter path not absolute", bnd, exampleBoundary(), set("agent.interpreters", interp("usr/bin/env", hex64("9"))), false},
		{"interpreter digest upper-case", bnd, exampleBoundary(), set("agent.interpreters", interp("/usr/bin/env", strings.ToUpper(hex64("a")))), false},
		{"interpreter digest short", bnd, exampleBoundary(), set("agent.interpreters", interp("/usr/bin/env", "abc")), false},
		{"unit outside the template", bnd, exampleBoundary(), set("profile.unit", "sshd.service"), false},
		{"unit path traversal", bnd, exampleBoundary(), set("profile.unit", "cilock-agent@../x.service"), false},
		{"unknown fact status", bnd, exampleBoundary(), func(m map[string]any) {
			m["readback"].([]any)[0].(map[string]any)["status"] = "probably"
		}, false},
		{"fact from an unnamed reader", bnd, exampleBoundary(), func(m map[string]any) {
			m["readback"].([]any)[0].(map[string]any)["source"] = "/proc/status"
		}, false},
		{"null dropins", bnd, exampleBoundary(), func(m map[string]any) { m["profile"].(map[string]any)["dropins"] = nil }, false},
		{"mounts absent", bnd, exampleBoundary(), set("mounts", nil), false},
		{"mounts unavailable, nothing read", bnd, exampleBoundary(), unavailable(nil), true},
		{"mounts failed, nothing read", bnd, exampleBoundary(), unavailable(func(m map[string]any) { m["status"] = "failed" }), true},
		{"mounts unavailable with an agent digest", bnd, exampleBoundary(), unavailable(func(m map[string]any) { m["agent_sha256"] = hex64("c") }), false},
		{"mounts unavailable with a host digest", bnd, exampleBoundary(), unavailable(func(m map[string]any) { m["host_sha256"] = hex64("d") }), false},
		{"mounts unavailable with an agent row", bnd, exampleBoundary(), unavailable(func(m map[string]any) {
			m["agent"] = []any{map[string]any{"id": 1, "parent": 0, "dev": "0:1", "root": "/", "point": "/"}}
		}), false},
		{"mounts unavailable with a host row", bnd, exampleBoundary(), unavailable(func(m map[string]any) {
			m["host_cover"] = []any{map[string]any{"id": 1, "parent": 0, "dev": "0:1", "root": "/", "point": "/", "fstype": "ext4"}}
		}), false},
		{"mounts unavailable with a denied row", bnd, exampleBoundary(), unavailable(func(m map[string]any) {
			m["denied_real"] = []any{map[string]any{"path": "/run/user", "real": "/run/user", "exists": true}}
		}), false},
		{"mounts unavailable without a pid", bnd, exampleBoundary(), unavailable(func(m map[string]any) { m["pid"] = 0 }), false},
		{"mounts observed with an empty digest", bnd, exampleBoundary(), set("mounts.agent_sha256", ""), false},
		{"mounts status unknown", bnd, exampleBoundary(), set("mounts.status", "guessed"), false},
		{"mounts from an unnamed reader", bnd, exampleBoundary(), set("mounts.source", "/proc/mounts"), false},
		{"mount root nsfs", bnd, exampleBoundary(), agentRoot("net:[4026532609]"), true},
		{"mount root nsfs id not a number", bnd, exampleBoundary(), agentRoot("net:[x]"), false},
		{"mount root nsfs id empty", bnd, exampleBoundary(), agentRoot("net:[]"), false},
		{"mount root relative", bnd, exampleBoundary(), agentRoot("../x"), false},
		{"mount root nsfs with a trailing path", bnd, exampleBoundary(), agentRoot("net:[1]/x"), false},
		{"mount dev not major:minor", bnd, exampleBoundary(), func(m map[string]any) {
			m["mounts"].(map[string]any)["agent"].([]any)[0].(map[string]any)["dev"] = "sda1"
		}, false},
		{"mount table past the cap", bnd, exampleBoundary(), set("mounts.agent", overCap()), false},
		{"missing coverage", bnd, exampleBoundary(), set("coverage", nil), false},
		// v4: who holds the session key, and the principal its leaf names.
		{"custody absent", bnd, exampleBoundary(), set("session.key_custody", nil), false},
		{"custody empty", bnd, exampleBoundary(), set("session.key_custody", ""), false},
		{"custody the agent", bnd, exampleBoundary(), set("session.key_custody", "agent"), false},
		{"custody tpm, not in v4's enum", bnd, exampleBoundary(), set("session.key_custody", "node-tpm"), false},
		{"principal absent", bnd, exampleBoundary(), set("session.principal", nil), false},
		{"principal empty", bnd, exampleBoundary(), set("session.principal", ""), false},
		{"principal not spiffe", bnd, exampleBoundary(), set("session.principal", strings.Replace(examplePrincipal, "spiffe:", "https:", 1)), false},
		{"principal a user, not an agent", bnd, exampleBoundary(), set("session.principal", strings.Replace(examplePrincipal, "/agent/", "/user/", 1)), false},
		{"principal with a trailing segment", bnd, exampleBoundary(), set("session.principal", examplePrincipal+"/x"), false},
		{"principal agent id a glob", bnd, exampleBoundary(), set("session.principal", examplePrincipal[:strings.LastIndex(examplePrincipal, "/")+1]+"*"), false},
		{"principal tenant upper-case", bnd, exampleBoundary(), set("session.principal", strings.Replace(examplePrincipal, "9f8e7d6c", "9F8E7D6C", 1)), false},
		{"principal without a trust domain", bnd, exampleBoundary(), set("session.principal", strings.Replace(examplePrincipal, "agents.testifysec.dev", "", 1)), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := asMap(t, c.base)
			c.mut(m)
			if err := c.schema.Validate(m); (err == nil) != c.ok {
				t.Fatalf("valid=%v, want %v: %v", err == nil, c.ok, err)
			}
		})
	}
}

// envNodeChain is `#!/usr/bin/env node` resolved: env first, then node.
func envNodeChain() []any {
	return []any{
		map[string]any{"path": "/usr/bin/env", "sha256": hex64("9"), "source": "shim-measured"},
		map[string]any{"path": "/usr/local/bin/node", "sha256": hex64("b"), "source": "shim-measured"},
	}
}

func interp(path, digest string) []any {
	return []any{map[string]any{"path": path, "sha256": digest, "source": "shim-measured"}}
}

// exampleMounts is a clean observed table, shaped like the C5b fixtures.
func exampleMounts() Mounts {
	m := Mounts{Status: "observed", Source: "node:/proc/mountinfo", PID: 4242,
		AgentSHA256: hex64("c"), HostSHA256: hex64("d"),
		Agent: []AgentMount{{313, 68, "259:1", "/", "/"}, {332, 313, "0:51", "/", "/run"},
			{414, 313, "259:1", "/srv/a2cprobe/ws", "/srv/a2cprobe/ws"}},
		HostCover: []HostMount{{28, 1, "259:1", "/", "/", "ext4"}}}
	for _, p := range RequiredDeniedPaths {
		m.DeniedReal = append(m.DeniedReal, DeniedReal{p, strings.Replace(p, "/var/run/", "/run/", 1), p != "/run/podman/podman.sock"})
	}
	return m
}

func overCap() []any {
	out := make([]any, 0, MaxAgentMounts+1)
	for i := 0; i <= MaxAgentMounts; i++ {
		out = append(out, map[string]any{"id": i + 1, "parent": 0, "dev": "0:1", "root": "/", "point": "/"})
	}
	return out
}

// unavailable rewrites the example's mounts to the nothing-read shape, then
// applies tweak to it.
func unavailable(tweak func(map[string]any)) func(map[string]any) {
	return func(m map[string]any) {
		mt := m["mounts"].(map[string]any)
		mt["status"], mt["agent_sha256"], mt["host_sha256"] = "unavailable", "", ""
		mt["agent"], mt["host_cover"], mt["denied_real"] = []any{}, []any{}, []any{}
		if tweak != nil {
			tweak(mt)
		}
	}
}

// agentRoot sets the first agent mount's root.
func agentRoot(root string) func(map[string]any) {
	return func(m map[string]any) {
		m["mounts"].(map[string]any)["agent"].([]any)[0].(map[string]any)["root"] = root
	}
}

// The kind table covers exactly the required denied set, and every kind is
// one the DeniedPath schema admits.
func TestDeniedPathKindCoversExactlyTheRequiredSet(t *testing.T) {
	f, _ := reflect.TypeOf(DeniedPath{}).FieldByName("Kind")
	enum := strings.Split(f.Tag.Get("jsonschema"), ",")
	if len(DeniedPathKind) != len(RequiredDeniedPaths) {
		t.Fatalf("%d kinds for %d required paths", len(DeniedPathKind), len(RequiredDeniedPaths))
	}
	for _, p := range RequiredDeniedPaths {
		if kind, ok := DeniedPathKind[p]; !ok || !slices.Contains(enum, "enum="+kind) {
			t.Errorf("%s: kind %q (present %v) is not in %v", p, kind, ok, enum)
		}
	}
}
