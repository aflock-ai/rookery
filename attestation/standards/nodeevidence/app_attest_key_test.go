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
	"strings"
	"testing"
	"time"
)

type appAttestKeyVector struct {
	NodeKeySPKISHA256 string `json:"node_key_spki_sha256"`
	AppAttestKeyID    string `json:"app_attest_key_id"`
	Statement         string `json:"statement"`
}

func loadAppAttestKeyVector(t *testing.T) (appAttestKeyVector, AppAttestKey) {
	t.Helper()
	raw, err := os.ReadFile("testdata/app_attest_key_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v appAttestKeyVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var st struct {
		Predicate AppAttestKey `json:"predicate"`
	}
	if err := json.Unmarshal([]byte(v.Statement), &st); err != nil {
		t.Fatal(err)
	}
	st.Predicate.VerifiedAt = st.Predicate.VerifiedAt.UTC()
	return v, st.Predicate
}

// The builder writes the golden statement byte for byte, and the parser reads it back to the same predicate and
// subject digests. A change to the shape changes these bytes, which is when the type's version moves.
func TestAppAttestKeyStatementMatchesTheGoldenVector(t *testing.T) {
	v, p := loadAppAttestKeyVector(t)
	got, err := NewAppAttestKeyStatement(v.NodeKeySPKISHA256, v.AppAttestKeyID, p)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != v.Statement {
		t.Fatalf("statement drifted from the golden vector:\n got %s\nwant %s", got, v.Statement)
	}
	parsed, err := ParseAppAttestKeyStatement(got)
	if err != nil {
		t.Fatal(err)
	}
	kid, _ := AppAttestKeyIDDigest(v.AppAttestKeyID)
	if parsed.NodeKeySPKISHA256 != v.NodeKeySPKISHA256 || parsed.AppAttestKeyIDDigest != kid || parsed.Predicate != p {
		t.Fatalf("parsed %+v, want %+v with digests %s %s", parsed, p, v.NodeKeySPKISHA256, kid)
	}
}

// Every member is required, a repeated or differently cased name is refused, a node_id must name this tenant and
// this node key, and nothing outside the shape is read around.
func TestParseAppAttestKeyStatementRefusesWhatItCannotRead(t *testing.T) {
	v, _ := loadAppAttestKeyVector(t)
	good := v.Statement
	nodeID := func() string {
		var st struct {
			Predicate AppAttestKey `json:"predicate"`
		}
		_ = json.Unmarshal([]byte(good), &st)
		return st.Predicate.NodeID
	}()
	otherNode := strings.Replace(nodeID, "/node/9", "/node/8", 1)
	for name, mutate := range map[string]func(string) string{
		"legacy statement type": func(s string) string {
			return strings.Replace(s, "https://in-toto.io/Statement/v1", "https://in-toto.io/Statement/v0.1", 1)
		},
		"another predicate type": func(s string) string {
			return strings.Replace(s, "node-app-attest-key/v1", "node-app-attest-key/v2", 1)
		},
		"unknown predicate member": func(s string) string {
			return strings.Replace(s, `"app_id":`, `"counter":7,"app_id":`, 1)
		},
		"differently cased member": func(s string) string { return strings.Replace(s, `"app_id":`, `"App_ID":`, 1) },
		"repeated member": func(s string) string {
			return strings.Replace(s, `"environment":"production"`, `"environment":"production","environment":"development"`, 1)
		},
		"missing member": func(s string) string { return strings.Replace(s, `"environment":"production",`, ``, 1) },
		"null member": func(s string) string {
			return strings.Replace(s, `"environment":"production"`, `"environment":null`, 1)
		},
		"unknown environment": func(s string) string {
			return strings.Replace(s, `"environment":"production"`, `"environment":"staging"`, 1)
		},
		"node of another key": func(s string) string { return strings.Replace(s, nodeID, otherNode, 1) },
		"bad app id":          func(s string) string { return strings.Replace(s, "ABCDE12345.", "abcde12345.", 1) },
		"time not in UTC": func(s string) string {
			return strings.Replace(s, "2026-11-07T15:04:05Z", "2026-11-07T09:04:05-06:00", 1)
		},
		"user with a source": func(s string) string {
			return strings.Replace(s, `"kind":"user",`, `"kind":"user","source":"10.0.0.1",`, 1)
		},
		"node with an email":    func(s string) string { return strings.Replace(s, `"kind":"user"`, `"kind":"node"`, 1) },
		"unknown requester key": func(s string) string { return strings.Replace(s, `"kind":"user",`, `"kind":"user","note":"x",`, 1) },
		"one subject": func(s string) string {
			return strings.Replace(s, `{"name":"app-attest-key-id",`, `{"name":"node-key-spki",`, 1)
		},
		"other subject name": func(s string) string {
			return strings.Replace(s, `"name":"app-attest-key-id"`, `"name":"app-attest-key"`, 1)
		},
		"second digest": func(s string) string {
			return strings.Replace(s, `"digest":{"sha256":`, `"digest":{"sha1":"00","sha256":`, 1)
		},
		"unknown statement key": func(s string) string { return strings.Replace(s, `"predicateType":`, `"note":"x","predicateType":`, 1) },
	} {
		bad := mutate(good)
		if bad == good {
			t.Fatalf("%s: the mutation did not apply", name)
		}
		if _, err := ParseAppAttestKeyStatement([]byte(bad)); err == nil {
			t.Errorf("%s: accepted\n%s", name, bad)
		}
	}
}

// A development key parses (the approval commit, not this statement, decides whether it may be approved, D-1), and
// a node requester is named by its source address.
func TestAppAttestKeyStatementAcceptsADevelopmentKeyAndANodeRequester(t *testing.T) {
	v, p := loadAppAttestKeyVector(t)
	p.Environment = "development"
	p.RequestedBy = AppAttestKeyRequester{Kind: "node", Source: "203.0.113.7"}
	b, err := NewAppAttestKeyStatement(v.NodeKeySPKISHA256, v.AppAttestKeyID, p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseAppAttestKeyStatement(b)
	if err != nil || got.Predicate != p {
		t.Fatalf("round trip: %v, %+v", err, got.Predicate)
	}
}

// The builder refuses what the parser would refuse, so the platform never signs a statement it cannot read.
func TestNewAppAttestKeyStatementRefusesBadInputs(t *testing.T) {
	v, p := loadAppAttestKeyVector(t)
	local := p
	local.VerifiedAt = p.VerifiedAt.In(time.FixedZone("CST", -6*3600))
	for name, c := range map[string]struct {
		node, kid string
		p         AppAttestKey
	}{
		"uppercase node digest": {strings.ToUpper(v.NodeKeySPKISHA256), v.AppAttestKeyID, p},
		"short key id":          {v.NodeKeySPKISHA256, v.AppAttestKeyID[:62], p},
		"another node key":      {strings.Repeat("ab", 32), v.AppAttestKeyID, p},
		"non-UTC time":          {v.NodeKeySPKISHA256, v.AppAttestKeyID, local},
	} {
		if _, err := NewAppAttestKeyStatement(c.node, c.kid, c.p); err == nil {
			t.Errorf("%s: built", name)
		}
	}
}

// The schema accepts the golden predicate and refuses a missing member, an unknown one, and a value outside an enum
// or pattern, by shape alone.
func TestAppAttestKeySchemaRequiresEveryMemberAndNoOther(t *testing.T) {
	v, _ := loadAppAttestKeyVector(t)
	var st map[string]any
	if err := json.Unmarshal([]byte(v.Statement), &st); err != nil {
		t.Fatal(err)
	}
	sch := compile(t, AppAttestKeySchema())
	pred := func() map[string]any {
		raw, _ := json.Marshal(st["predicate"])
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		return m
	}
	if err := sch.Validate(pred()); err != nil {
		t.Fatalf("golden predicate refused: %v", err)
	}
	for name, mutate := range map[string]func(m map[string]any){
		"missing member":      func(m map[string]any) { delete(m, "attestation_sha256") },
		"unknown member":      func(m map[string]any) { m["counter"] = 7.0 },
		"unknown environment": func(m map[string]any) { m["environment"] = "staging" },
		"bad digest":          func(m map[string]any) { m["attestation_sha256"] = "ABC" },
		"unknown kind":        func(m map[string]any) { m["requested_by"] = map[string]any{"kind": "robot"} },
	} {
		m := pred()
		mutate(m)
		if err := sch.Validate(m); err == nil {
			t.Errorf("%s: the schema accepted it", name)
		}
	}
}
