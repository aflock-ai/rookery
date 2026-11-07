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

package credentialuse

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func hexOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func validIssuance() Issuance {
	exp := time.Date(2026, 11, 6, 12, 30, 0, 0, time.UTC)
	return Issuance{
		Version:  IssuanceVersion,
		RecordID: "0b8a6f5e-3c1d-4e2f-9a7b-1c2d3e4f5a6b",
		Kind:     KindIssuance,
		Broker:   BrokerB1,
		Caller: Caller{
			Iss:            GitHubIssuer,
			Aud:            "https://sts.platform.testifysec.com",
			Sub:            "repo:testifysec/judge:ref:refs/heads/main",
			Repository:     "testifysec/judge",
			RepositoryID:   "648234269",
			JobWorkflowRef: "testifysec/judge/.github/workflows/auto-arm.yml@refs/heads/main",
			WorkflowRef:    "testifysec/judge/.github/workflows/auto-arm.yml@refs/heads/main",
			Ref:            "refs/heads/main",
			RefProtected:   true,
			EventName:      "pull_request_target",
			RunID:          "42320876443",
			RunAttempt:     "1",
			Sha:            strings.Repeat("a", 40),
			Jti:            "5e7c1a2b-0000-4000-8000-000000000001",
			Exp:            exp.Unix(),
		},
		CallerTokenSHA256: hexOf("caller-token"),
		Rule:              "judge/auto-arm",
		Upstream:          "api.github.com",
		Scope:             json.RawMessage(`{"repositories":["judge"],"permissions":{"pull_requests":"write"}}`),
		ExpiresAt:         &exp,
		TokenSHA256:       hexOf("issued-token"),
		RecordedAt:        exp.Add(-time.Hour),
	}
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func TestDecodeRoundTrip(t *testing.T) {
	p := validIssuance()
	got, err := Decode(marshal(t, p))
	require.NoError(t, err)
	assert.Equal(t, p.RecordID, got.RecordID)
	assert.Equal(t, p.Caller, got.Caller)
	assert.JSONEq(t, string(p.Scope), string(got.Scope))
	require.NotNil(t, got.ExpiresAt)
	assert.True(t, p.ExpiresAt.Equal(*got.ExpiresAt))
}

// Every key of the predicate's JSON, mutated one way at a time, must be
// refused: the decode never yields a predicate it would not have written.
func TestDecodeRefuses(t *testing.T) {
	good := string(marshal(t, validIssuance()))
	replace := func(old, new string) string {
		require.Contains(t, good, old)
		return strings.Replace(good, old, new, 1)
	}
	cases := map[string]string{
		"unknown top-level field":     replace(`"version":"0.1"`, `"version":"0.1","extra":1`),
		"unknown caller field":        replace(`"iss":`, `"extra":"x","iss":`),
		"cased key":                   replace(`"record_id"`, `"Record_ID"`),
		"duplicate key":               replace(`"version":"0.1"`, `"version":"0.1","version":"0.1"`),
		"duplicate key inside scope":  replace(`{"repositories"`, `{"a":1,"a":2,"repositories"`),
		"null value":                  replace(`"rule":"judge/auto-arm"`, `"rule":null`),
		"trailing data":               good + `{}`,
		"wrong version":               replace(`"version":"0.1"`, `"version":"0.2"`),
		"record_id not uuid v4":       replace(validIssuance().RecordID, "0b8a6f5e-3c1d-1e2f-9a7b-1c2d3e4f5a6b"),
		"record_id upper case":        replace(validIssuance().RecordID, strings.ToUpper(validIssuance().RecordID)),
		"unknown kind":                replace(`"kind":"issuance"`, `"kind":"grant"`),
		"unknown broker":              replace(`"broker":"b1"`, `"broker":"b9"`),
		"issuer not github":           replace(`"iss":"https://token.actions.githubusercontent.com"`, `"iss":"https://token.actions.githubusercontent.com.evil"`),
		"empty job_workflow_ref":      replace(`"job_workflow_ref":"testifysec/judge/.github/workflows/auto-arm.yml@refs/heads/main"`, `"job_workflow_ref":""`),
		"repository_id not numeric":   replace(`"repository_id":"648234269"`, `"repository_id":"648234269x"`),
		"run_id not numeric":          replace(`"run_id":"42320876443"`, `"run_id":"../1"`),
		"repository not owner/name":   replace(`"repository":"testifysec/judge"`, `"repository":"testifysec/judge/../x"`),
		"sha not 40 hex":              replace(strings.Repeat("a", 40), strings.Repeat("a", 39)),
		"caller token hash short":     replace(hexOf("caller-token"), hexOf("caller-token")[:63]),
		"token hash upper case":       replace(hexOf("issued-token"), strings.ToUpper(hexOf("issued-token"))),
		"scope not an object":         replace(`"scope":{"repositories":["judge"],"permissions":{"pull_requests":"write"}}`, `"scope":["judge"]`),
		"issuance without token hash": replace(`,"token_sha256":"`+hexOf("issued-token")+`"`, ``),
		"control char in rule":        replace(`"rule":"judge/auto-arm"`, `"rule":"judge/auto-arm\n"`),
		"not utf-8":                   replace(`"upstream":"api.github.com"`, "\"upstream\":\"api.github.com\xff\""),
		"byte order mark":             "\xef\xbb\xbf" + good,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Decode([]byte(in))
			assert.Error(t, err)
		})
	}
}

// A field the record always writes is refused when absent, at any depth,
// even where its zero value would validate: an omitted ref_protected must
// not decode as false and then be signed as a claim the input never made.
func TestDecodeRefusesEveryOmittedRequiredField(t *testing.T) {
	var top, caller map[string]json.RawMessage
	good := marshal(t, validIssuance())
	require.NoError(t, json.Unmarshal(good, &top))
	require.NoError(t, json.Unmarshal(top["caller"], &caller))
	optional := map[string]bool{"expires_at": true, "token_sha256": true, "environment": true}
	for key := range top {
		if optional[key] {
			continue
		}
		t.Run(key, func(t *testing.T) {
			m := map[string]json.RawMessage{}
			for k, v := range top {
				m[k] = v
			}
			delete(m, key)
			_, err := Decode(marshal(t, m))
			assert.Error(t, err)
		})
	}
	for key := range caller {
		if optional[key] {
			continue
		}
		t.Run("caller."+key, func(t *testing.T) {
			c := map[string]json.RawMessage{}
			for k, v := range caller {
				c[k] = v
			}
			delete(c, key)
			m := map[string]json.RawMessage{}
			for k, v := range top {
				m[k] = v
			}
			m["caller"] = marshal(t, c)
			_, err := Decode(marshal(t, m))
			assert.Error(t, err)
		})
	}

	// Explicitly false is a claim and decodes as one.
	p := validIssuance()
	p.Caller.RefProtected = false
	got, err := Decode(marshal(t, p))
	require.NoError(t, err)
	assert.False(t, got.Caller.RefProtected)
}

func TestValidateKindShapes(t *testing.T) {
	p := validIssuance()
	p.Caller.Exp = 0
	assert.Error(t, Validate(p), "a caller token always has an expiry")

	p = validIssuance()
	p.ExpiresAt = nil
	assert.Error(t, Validate(p), "an issuance names the expiry of what it issued")

	for _, kind := range []string{KindProxiedCall, KindDenial} {
		p := validIssuance()
		p.Kind = kind
		assert.Error(t, Validate(p), "%s issues nothing, so it carries no token hash or expiry", kind)
		p.ExpiresAt, p.TokenSHA256 = nil, ""
		assert.NoError(t, Validate(p), kind)
	}
}

func TestDecodeRefusesOverCap(t *testing.T) {
	p := validIssuance()
	p.Scope = json.RawMessage(`{"k":"` + strings.Repeat("x", MaxScopeBytes) + `"}`)
	_, err := Decode(marshal(t, p))
	assert.Error(t, err)

	_, err = Decode([]byte(`{"version":"` + strings.Repeat("x", MaxRecordBytes) + `"}`))
	assert.Error(t, err)
}

func TestSubjects(t *testing.T) {
	p := validIssuance()
	subjects, err := SubjectsOf(p)
	require.NoError(t, err)

	url := "https://github.com/testifysec/judge/actions/runs/42320876443"
	sha := cryptoutil.DigestValue{Hash: crypto.SHA256}
	require.Contains(t, subjects, "pipelineurl:"+url)
	// The same digest the github attestor puts on every collection of the run.
	assert.Equal(t, hexOf(url), subjects["pipelineurl:"+url][sha])
	require.Contains(t, subjects, "ci-credential:"+p.TokenSHA256)
	assert.Equal(t, p.TokenSHA256, subjects["ci-credential:"+p.TokenSHA256][sha])
	assert.Len(t, subjects, 2)

	p.Kind, p.ExpiresAt, p.TokenSHA256 = KindProxiedCall, nil, ""
	subjects, err = SubjectsOf(p)
	require.NoError(t, err)
	assert.Len(t, subjects, 1, "a proxied call has no credential subject")
}

func TestCollectionName(t *testing.T) {
	assert.Equal(t, "ci-broker-b1", CollectionName(BrokerB1))
	assert.Equal(t, "ci-broker-b3", CollectionName(BrokerB3))
	assert.Equal(t, "ci-broker-b5", CollectionName(BrokerB5))
}

func TestValidateAdmitsEachBroker(t *testing.T) {
	for _, b := range []string{BrokerB1, BrokerB2, BrokerB3, BrokerB5} {
		p := validIssuance()
		p.Broker = b
		assert.NoError(t, Validate(p), b)
	}
	p := validIssuance()
	p.Broker = "b4"
	assert.Error(t, Validate(p), "b4, the release signer, keeps no record here")
}

func TestAttestorContract(t *testing.T) {
	a := NewAttestor(validIssuance())
	var _ attestation.Attestor = a
	assert.Equal(t, IssuanceType, a.Type())
	assert.Equal(t, "https://aflock.ai/attestations/ci-broker-issuance/v0.1", a.Type())
	assert.Error(t, a.Attest(nil), "cilock never runs the record writer's predicate")

	// The attestation in a collection marshals as the bare predicate.
	assert.JSONEq(t, string(marshal(t, validIssuance())), string(marshal(t, a)))

	s := a.Schema()
	require.NotNil(t, s)
	b := marshal(t, s)
	for _, field := range []string{"record_id", "caller_token_sha256", "job_workflow_ref", "recorded_at", "token_sha256"} {
		assert.Contains(t, string(b), `"`+field+`"`)
	}
}

func TestStrictUnmarshalIntoOtherTypes(t *testing.T) {
	type req struct {
		A string          `json:"a"`
		B json.RawMessage `json:"b"`
	}
	var r req
	require.NoError(t, StrictUnmarshal([]byte(`{"a":"x","b":{"k":[1,{"j":2}]}}`), &r, 1024))
	assert.Equal(t, "x", r.A)
	assert.Error(t, StrictUnmarshal([]byte(`{"a":"x","A":"y"}`), &r, 1024))
	assert.Error(t, StrictUnmarshal([]byte(`{"a":"x"}`), &r, 1024), "b is required")
	assert.Error(t, StrictUnmarshal([]byte(`{"a":"x"}`), &r, 5), "over the byte cap")
	assert.Error(t, StrictUnmarshal([]byte(`{"a":"x"} {}`), &r, 1024))
	assert.Error(t, StrictUnmarshal([]byte(`[]`), &r, 1024))
	deep := strings.Repeat(`[`, 40) + strings.Repeat(`]`, 40)
	assert.Error(t, StrictUnmarshal([]byte(`{"a":"x","b":`+deep+`}`), &r, 1024))
}
