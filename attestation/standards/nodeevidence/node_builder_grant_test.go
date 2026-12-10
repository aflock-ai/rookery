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
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	grantTenant = "8c1d6f3e-2b4a-4c5d-9e6f-7a8b9c0d1e2f"
	grantNode   = "3f2e1d0c-9b8a-4766-8554-433221100fed"
	grantUser   = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	grantID     = "5e6f7a8b-9c0d-4e1f-a2b3-c4d5e6f7a8b9"
)

var grantRegistrationGitoid = "gitoid:blob:sha256:" + strings.Repeat("ab", 32)

func gitlabGrant() NodeBuilderGrant {
	return NodeBuilderGrant{
		GrantID:            grantID,
		TenantID:           grantTenant,
		NodeID:             "spiffe://platform.testifysec.com/tenant/" + grantTenant + "/node/" + grantNode,
		Pool:               "prod-gitlab",
		CIKind:             "gitlab",
		CIInstanceURL:      "https://gitlab.courts-demo.internal",
		RunnerIDs:          []string{"2", "17"},
		RunnerConfigSHA256: strings.Repeat("c", 64),
		RefAllowlist:       []string{"refs/heads/main", "refs/tags/v*"},
		GrantedAt:          time.Date(2026, 12, 9, 20, 0, 0, 0, time.UTC),
		GrantedBy:          grantUser,
		GrantedAAL:         "aal2",
		GrantedAttestation: GrantAttestationAdminOwnedRunner,
	}
}

type grantVector struct {
	RegistrationGitoid string `json:"registration_gitoid"`
	Statement          string `json:"statement"`
}

// The builder writes the golden statement byte for byte and the parser reads it back to the same predicate. A
// change to these bytes is a change to the predicate, which is when its version moves.
func TestNodeBuilderGrantStatementMatchesTheGoldenVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/node_builder_grant_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v grantVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	got, err := NewNodeBuilderGrantStatement(v.RegistrationGitoid, gitlabGrant())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != v.Statement {
		t.Fatalf("statement drifted from the golden vector:\n got %s\nwant %s", got, v.Statement)
	}
	st, err := ParseNodeBuilderGrantStatement(got)
	if err != nil {
		t.Fatal(err)
	}
	if st.RegistrationGitoid != v.RegistrationGitoid || st.Revoked() || st.Predicate.Pool != "prod-gitlab" {
		t.Fatalf("parsed back wrong: %+v", st)
	}
}

func TestNodeBuilderGrantRevocationAndGitHubRoundTrip(t *testing.T) {
	rev := gitlabGrant()
	at := time.Date(2026, 12, 10, 1, 0, 0, 0, time.UTC)
	rev.RevokedAt, rev.RevokedReason = &at, "node tainted: privileged container started"
	gh := gitlabGrant()
	gh.CIKind, gh.CIInstanceURL, gh.RunnerIDs, gh.PoolMaxAgeS = "github", "https://github.com", nil, 3600
	gh.GitHubGroups = []GitHubRunnerGroup{{RunnerGroupID: "4", Repository: "courts/docket"}}
	for name, p := range map[string]NodeBuilderGrant{"revocation": rev, "github": gh} {
		b, err := NewNodeBuilderGrantStatement(grantRegistrationGitoid, p)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		st, err := ParseNodeBuilderGrantStatement(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if st.Revoked() != (name == "revocation") {
			t.Fatalf("%s: Revoked() = %v", name, st.Revoked())
		}
	}
}

// Every way a statement can be wrong is refused by the parser. Each case edits a valid statement as JSON, so the
// builder's own checks cannot hide a parser gap.
func TestNodeBuilderGrantStatementRefuses(t *testing.T) {
	cases := map[string]func(st map[string]any, p map[string]any){
		"unknown predicate member": func(_, p map[string]any) { p["extra"] = true },
		"missing required member":  func(_, p map[string]any) { delete(p, "ref_allowlist") },
		"null required member":     func(_, p map[string]any) { p["pool"] = nil },
		"null optional member":     func(_, p map[string]any) { p["revoked_at"] = nil },
		"both runner lists": func(_, p map[string]any) {
			p["github_groups"] = []any{map[string]any{"runner_group_id": "4", "repository": "a/b"}}
		},
		"no runner list":            func(_, p map[string]any) { delete(p, "runner_ids") },
		"repeated runner id":        func(_, p map[string]any) { p["runner_ids"] = []any{"2", "2"} },
		"non-decimal runner id":     func(_, p map[string]any) { p["runner_ids"] = []any{"02"} },
		"gitlab with pool max age":  func(_, p map[string]any) { p["pool_max_age_s"] = 60 },
		"revoked_at without reason": func(_, p map[string]any) { p["revoked_at"] = "2026-12-10T01:00:00Z" },
		"reason without revoked_at": func(_, p map[string]any) { p["revoked_reason"] = "x" },
		"revoked before granted":    func(_, p map[string]any) { p["revoked_at"], p["revoked_reason"] = "2026-12-01T00:00:00Z", "x" },
		"merge request ref":         func(_, p map[string]any) { p["ref_allowlist"] = []any{"refs/merge-requests/1/head"} },
		"short ref":                 func(_, p map[string]any) { p["ref_allowlist"] = []any{"main"} },
		"empty ref list":            func(_, p map[string]any) { p["ref_allowlist"] = []any{} },
		"bad ref pattern":           func(_, p map[string]any) { p["ref_allowlist"] = []any{"refs/heads/["} },
		"http instance":             func(_, p map[string]any) { p["ci_instance_url"] = "http://gitlab.courts-demo.internal" },
		"trailing slash instance":   func(_, p map[string]any) { p["ci_instance_url"] = "https://gitlab.courts-demo.internal/" },
		"userinfo instance":         func(_, p map[string]any) { p["ci_instance_url"] = "https://u:p@gitlab.courts-demo.internal" },
		"aal1 grant":                func(_, p map[string]any) { p["granted_aal"] = "aal1" },
		"no admin attestation":      func(_, p map[string]any) { p["granted_attestation"] = "none" },
		"node in another tenant":    func(_, p map[string]any) { p["tenant_id"] = grantUser },
		"granted_at not UTC":        func(_, p map[string]any) { p["granted_at"] = "2026-12-09T22:00:00+02:00" },
		"uppercase pool":            func(_, p map[string]any) { p["pool"] = "Prod" },
		"two subjects":              func(st, _ map[string]any) { st["subject"] = append(st["subject"].([]any), st["subject"].([]any)[0]) },
		"subject wrong name":        func(st, _ map[string]any) { st["subject"].([]any)[0].(map[string]any)["name"] = "other" },
		"subject two digests": func(st, _ map[string]any) {
			st["subject"].([]any)[0].(map[string]any)["digest"].(map[string]any)["sha1"] = "a"
		},
		"another predicate type": func(st, _ map[string]any) {
			st["predicateType"] = "https://pushgate.dev/attestations/node-registration/v4"
		},
		"unknown statement member":              func(st, _ map[string]any) { st["extra"] = 1 },
		"empty github_groups beside runner_ids": func(_, p map[string]any) { p["github_groups"] = []any{} },
		"empty revoked_reason":                  func(_, p map[string]any) { p["revoked_reason"] = "" },
		"port-only instance":                    func(_, p map[string]any) { p["ci_instance_url"] = "https://:443" },
		"empty query instance":                  func(_, p map[string]any) { p["ci_instance_url"] = "https://gitlab.courts-demo.internal?" },
		"uppercase instance host":               func(_, p map[string]any) { p["ci_instance_url"] = "https://GITLAB.courts-demo.internal" },
		"explicit default port":                 func(_, p map[string]any) { p["ci_instance_url"] = "https://gitlab.courts-demo.internal:443" },
		"zero-padded default port":              func(_, p map[string]any) { p["ci_instance_url"] = "https://gitlab.courts-demo.internal:0443" },
		"zero-padded port":                      func(_, p map[string]any) { p["ci_instance_url"] = "https://gitlab.courts-demo.internal:08443" },
		"empty port":                            func(_, p map[string]any) { p["ci_instance_url"] = "https://gitlab.courts-demo.internal:" },
		"port out of range":                     func(_, p map[string]any) { p["ci_instance_url"] = "https://gitlab.courts-demo.internal:70000" },
		"wrong-case group member": func(_, p map[string]any) {
			delete(p, "runner_ids")
			p["ci_kind"], p["pool_max_age_s"] = "github", 3600
			p["github_groups"] = []any{map[string]any{"runner_group_id": "4", "REPOSITORY": "courts/docket"}}
		},
	}
	good, err := NewNodeBuilderGrantStatement(grantRegistrationGitoid, gitlabGrant())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseNodeBuilderGrantStatement(good); err != nil {
		t.Fatalf("the unmodified statement must parse: %v", err)
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			var st map[string]any
			if err := json.Unmarshal(good, &st); err != nil {
				t.Fatal(err)
			}
			edit(st, st["predicate"].(map[string]any))
			b, err := json.Marshal(st)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseNodeBuilderGrantStatement(b); err == nil {
				t.Fatalf("%s was accepted", name)
			}
		})
	}
}

// The reflected schema compiles and accepts both grant shapes, and its comma-quantified patterns survived
// reflection (a comma in a jsonschema tag would have split them).
func TestNodeBuilderGrantSchemaAcceptsBothShapes(t *testing.T) {
	s := compile(t, NodeBuilderGrantSchema())
	gh := gitlabGrant()
	gh.CIKind, gh.CIInstanceURL, gh.RunnerIDs, gh.PoolMaxAgeS = "github", "https://github.com", nil, 3600
	gh.GitHubGroups = []GitHubRunnerGroup{{RunnerGroupID: "4", Repository: "courts/docket"}}
	for name, p := range map[string]NodeBuilderGrant{"gitlab": gitlabGrant(), "github": gh} {
		if err := s.Validate(asMap(t, p)); err != nil {
			t.Fatalf("%s: schema refused a valid grant: %v", name, err)
		}
	}
	bad := gitlabGrant()
	bad.Pool = "Prod"
	if err := s.Validate(asMap(t, bad)); err == nil {
		t.Fatal("schema accepted an uppercase pool: its pattern did not survive reflection")
	}
}

// An empty optional member is refused by its value, not its spelling: "[ ]" and "\t[]" are as empty as "[]".
// The bytes are edited after marshalling, because json.Marshal would compact a RawMessage.
func TestNodeBuilderGrantRefusesSpacedEmptyMembers(t *testing.T) {
	good, err := NewNodeBuilderGrantStatement(grantRegistrationGitoid, gitlabGrant())
	if err != nil {
		t.Fatal(err)
	}
	for _, empty := range []string{`[ ]`, "[\t]", `[` + "\n" + `]`} {
		b := strings.Replace(string(good), `"runner_ids":`, `"github_groups":`+empty+`,"runner_ids":`, 1)
		if b == string(good) {
			t.Fatal("the edit did not apply")
		}
		if _, err := ParseNodeBuilderGrantStatement([]byte(b)); err == nil {
			t.Fatalf("github_groups %q beside runner_ids was accepted", empty)
		}
	}
}

// Two refs that differ only in invalid UTF-8 bytes would serialize to the same U+FFFD string; the builder refuses
// invalid UTF-8 before it marshals, so no signed statement can carry a ref other than the one validated.
func TestNodeBuilderGrantRefusesInvalidUTF8(t *testing.T) {
	p := gitlabGrant()
	p.RefAllowlist = []string{"refs/heads/a\xfe", "refs/heads/a\xff"}
	if _, err := NewNodeBuilderGrantStatement(grantRegistrationGitoid, p); err == nil {
		t.Fatal("refs with invalid UTF-8 were accepted")
	}
	p = gitlabGrant()
	at := p.GrantedAt.Add(time.Hour)
	p.RevokedAt, p.RevokedReason = &at, "bad \xff"
	if _, err := NewNodeBuilderGrantStatement(grantRegistrationGitoid, p); err == nil {
		t.Fatal("a revoked_reason with invalid UTF-8 was accepted")
	}
}

func TestNewNodeBuilderGrantStatementRefusesABadRegistrationGitoid(t *testing.T) {
	for _, g := range []string{"", strings.Repeat("ab", 32), "gitoid:blob:sha1:" + strings.Repeat("a", 40), "gitoid:blob:sha256:" + strings.Repeat("AB", 32)} {
		if _, err := NewNodeBuilderGrantStatement(g, gitlabGrant()); err == nil {
			t.Fatalf("registration gitoid %q was accepted", g)
		}
	}
}

// The schema states the rules the parser enforces that a struct tag cannot: each ci_kind's runner list and
// pool_max_age_s, and revoked_at with revoked_reason. Each case edits a valid grant as JSON.
func TestNodeBuilderGrantSchemaStatesTheConditionalRules(t *testing.T) {
	s := compile(t, NodeBuilderGrantSchema())
	github := func(m map[string]any) {
		m["ci_kind"], m["ci_instance_url"], m["pool_max_age_s"] = "github", "https://github.com", 3600.0
		m["github_groups"] = []any{map[string]any{"runner_group_id": "4", "repository": "courts/docket"}}
		delete(m, "runner_ids")
	}
	refused := map[string]func(m map[string]any){
		"gitlab without runner_ids": func(m map[string]any) { delete(m, "runner_ids") },
		"gitlab with github_groups": func(m map[string]any) {
			m["github_groups"] = []any{map[string]any{"runner_group_id": "4", "repository": "a/b"}}
		},
		"gitlab with pool_max_age_s": func(m map[string]any) { m["pool_max_age_s"] = 60.0 },
		"github with runner_ids":     func(m map[string]any) { github(m); m["runner_ids"] = []any{"2"} },
		"github without groups":      func(m map[string]any) { github(m); delete(m, "github_groups") },
		"github with zero max age":   func(m map[string]any) { github(m); m["pool_max_age_s"] = 0.0 },
		"revoked_at alone":           func(m map[string]any) { m["revoked_at"] = "2026-12-10T00:00:00Z" },
		"revoked_reason alone":       func(m map[string]any) { m["revoked_reason"] = "tainted" },
		"empty runner_ids":           func(m map[string]any) { m["runner_ids"] = []any{} },
		"zero-padded runner id":      func(m map[string]any) { m["runner_ids"] = []any{"02"} },
		"repeated runner id":         func(m map[string]any) { m["runner_ids"] = []any{"2", "2"} },
		"257 runner ids": func(m map[string]any) {
			ids := make([]any, 257)
			for i := range ids {
				ids[i] = strconv.Itoa(i + 1)
			}
			m["runner_ids"] = ids
		},
		"empty github_groups": func(m map[string]any) { github(m); m["github_groups"] = []any{} },
		"repeated github group": func(m map[string]any) {
			github(m)
			g := map[string]any{"runner_group_id": "4", "repository": "courts/docket"}
			m["github_groups"] = []any{g, g}
		},
	}
	for name, edit := range refused {
		m := asMap(t, gitlabGrant())
		edit(m)
		if err := s.Validate(m); err == nil {
			t.Errorf("%s: the schema accepted it", name)
		}
	}
	gh := asMap(t, gitlabGrant())
	github(gh)
	revoked := asMap(t, gitlabGrant())
	revoked["revoked_at"], revoked["revoked_reason"] = "2026-12-10T00:00:00Z", "tainted"
	for name, m := range map[string]map[string]any{"github": gh, "revocation": revoked} {
		if err := s.Validate(m); err != nil {
			t.Errorf("%s: the schema refused a valid grant: %v", name, err)
		}
	}
}
