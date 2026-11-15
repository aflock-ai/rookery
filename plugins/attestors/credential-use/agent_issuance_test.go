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
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	agentTenant = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	agentID     = "11111111-2222-4333-8444-555555555555"
	agentSub    = "spiffe://platform.testifysec.com/tenant/" + agentTenant + "/agent/" + agentID
)

func validAgentIssuance() Issuance {
	p := validIssuance()
	p.Version = IssuanceVersionAgent
	p.Broker = BrokerB2
	p.Caller = Caller{}
	p.AgentCaller = &AgentCaller{
		Iss:      "https://platform.testifysec.com/fulcio/oidc",
		Aud:      "urn:testifysec:aud:cf-broker:device-key",
		Sub:      agentSub,
		TenantID: agentTenant,
		AgentID:  agentID,
		Jti:      "5e7c1a2b-0000-4000-8000-000000000002",
		Exp:      1793000000,
	}
	return p
}

func TestAgentIssuanceRoundTripCarriesNoGitHubCaller(t *testing.T) {
	p := validAgentIssuance()
	raw := marshal(t, p)
	assert.NotContains(t, string(raw), `"caller":`, "an agent record has no GitHub caller block")
	got, err := Decode(raw)
	require.NoError(t, err)
	assert.Equal(t, p.AgentCaller, got.AgentCaller)
	assert.Equal(t, IssuanceVersionAgent, got.Version)
}

// A GitHub record is byte-for-byte what it was: no agent_caller key, version 0.1.
func TestGitHubIssuanceBytesUnchanged(t *testing.T) {
	raw := string(marshal(t, validIssuance()))
	assert.NotContains(t, raw, "agent_caller")
	assert.Contains(t, raw, `"version":"0.1"`)
	assert.Contains(t, raw, `"caller":{"iss":"https://token.actions.githubusercontent.com"`)
}

func TestAgentIssuanceRefuses(t *testing.T) {
	mut := func(f func(p *Issuance)) Issuance { p := validAgentIssuance(); f(&p); return p }
	cases := map[string]Issuance{
		"both callers":    mut(func(p *Issuance) { p.Caller = validIssuance().Caller }),
		"no agent caller": mut(func(p *Issuance) { p.AgentCaller = nil }),
		"0.1 carrying an agent caller": mut(func(p *Issuance) {
			g := validIssuance()
			g.AgentCaller = p.AgentCaller
			*p = g
		}),
		"sub not spiffe":           mut(func(p *Issuance) { p.AgentCaller.Sub = "agent:" + agentID }),
		"sub extra path":           mut(func(p *Issuance) { p.AgentCaller.Sub += "/x" }),
		"sub other tenant":         mut(func(p *Issuance) { p.AgentCaller.TenantID = "00000000-0000-4000-8000-000000000000" }),
		"sub other agent":          mut(func(p *Issuance) { p.AgentCaller.AgentID = "00000000-0000-4000-8000-000000000000" }),
		"sub uppercase uuid":       mut(func(p *Issuance) { p.AgentCaller.Sub = strings.ToUpper(p.AgentCaller.Sub) }),
		"sub is a github subject":  mut(func(p *Issuance) { p.AgentCaller.Sub = "repo:testifysec/judge:ref:refs/heads/main" }),
		"issuer not https":         mut(func(p *Issuance) { p.AgentCaller.Iss = "http://platform.testifysec.com/fulcio/oidc" }),
		"issuer is github":         mut(func(p *Issuance) { p.AgentCaller.Iss = GitHubIssuer }),
		"no audience":              mut(func(p *Issuance) { p.AgentCaller.Aud = "" }),
		"no jti":                   mut(func(p *Issuance) { p.AgentCaller.Jti = "" }),
		"no exp":                   mut(func(p *Issuance) { p.AgentCaller.Exp = 0 }),
		"control char in audience": mut(func(p *Issuance) { p.AgentCaller.Aud = "a\nb" }),
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, Validate(p))
		})
	}
	require.NoError(t, Validate(validAgentIssuance()))
}

func TestAgentIssuanceDecodeRefusesUnknownAndOmitted(t *testing.T) {
	good := string(marshal(t, validAgentIssuance()))
	require.Contains(t, good, `"agent_caller":{`)
	for name, bad := range map[string]string{
		"unknown agent field": strings.Replace(good, `"agent_caller":{`, `"agent_caller":{"extra":1,`, 1),
		"duplicate key":       strings.Replace(good, `"agent_caller":{`, `"agent_caller":{"iss":"x",`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Decode([]byte(bad))
			assert.Error(t, err)
		})
	}
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(good), &m))
	var ac map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(m["agent_caller"], &ac))
	for k := range ac {
		t.Run("omit "+k, func(t *testing.T) {
			cp := map[string]json.RawMessage{}
			for kk, v := range ac {
				if kk != k {
					cp[kk] = v
				}
			}
			m2 := map[string]json.RawMessage{}
			for kk, v := range m {
				m2[kk] = v
			}
			m2["agent_caller"] = marshal(t, cp)
			_, err := Decode(marshal(t, m2))
			assert.Error(t, err)
		})
	}
}

func TestAgentSubjectsAndType(t *testing.T) {
	p := validAgentIssuance()
	subs, err := SubjectsOf(p)
	require.NoError(t, err)
	_, hasAgent := subs[SubjectAgentPrefix+agentSub]
	assert.True(t, hasAgent, "the caller is the agent subject")
	for k := range subs {
		assert.False(t, strings.HasPrefix(k, SubjectPipelinePrefix), "no pipelineurl for an agent: %s", k)
	}
	assert.Contains(t, subs, SubjectCredentialPrefix+p.TokenSHA256)

	assert.Equal(t, IssuanceTypeAgent, NewAttestor(p).Type())
	assert.Equal(t, IssuanceType, NewAttestor(validIssuance()).Type())
	assert.NotEqual(t, IssuanceType, IssuanceTypeAgent)
}
