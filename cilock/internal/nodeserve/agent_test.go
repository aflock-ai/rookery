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

package nodeserve

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/nodesigner"
)

const (
	nodeTenant  = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"
	otherTenant = "11111111-2222-4333-8444-555555555555"
	agentURI    = "spiffe://td/tenant/" + nodeTenant + "/agent/a"
)

// fakeAgent is a NodeAgent over a stored credential and an exchange that
// answers as agentURI, counting exchanges.
func fakeAgent(cred *auth.AgentCredential, exchanges *int) *NodeAgent {
	return &NodeAgent{
		PlatformURL: "https://platform.example", TenantID: nodeTenant,
		lookup: func(string) (*auth.AgentCredential, error) { return cred, nil },
		exchange: func(string, auth.AgentCredential) (auth.AgentSigningIdentity, error) {
			*exchanges++
			return auth.AgentSigningIdentity{Token: "tok", SPIFFEID: agentURI, UploadToken: "bearer"}, nil
		},
	}
}

func TestNodeAgentSignsAsItsOnePrincipalForEveryUser(t *testing.T) {
	n := 0
	a := fakeAgent(&auth.AgentCredential{TenantID: nodeTenant, AgentID: "a"}, &n)
	id, err := a.identity()
	require.NoError(t, err)
	a.SPIFFEID = id.SPIFFEID
	for _, user := range []string{"agent1", "agent2"} {
		p, err := a.Principal(user)
		require.NoError(t, err)
		require.Equal(t, agentURI, p, "one principal per node, whoever launched")
	}
	got, err := a.Exchange(context.Background(), agentURI)
	require.NoError(t, err)
	require.Equal(t, nodesigner.Identity{Token: "tok", SPIFFEID: agentURI, UploadToken: "bearer"}, got)
	require.Equal(t, 2, n)
}

func TestNodeAgentRefusesWhatItCannotSignFor(t *testing.T) {
	for name, tc := range map[string]struct {
		cred      *auth.AgentCredential
		lookupErr error
		exchErr   error
		principal string
	}{
		"no principal enrolled":          {cred: nil},
		"store unreadable":               {lookupErr: errors.New("permission denied")},
		"principal from another tenant":  {cred: &auth.AgentCredential{TenantID: otherTenant, AgentID: "a"}},
		"exchange refused":               {cred: &auth.AgentCredential{TenantID: nodeTenant, AgentID: "a"}, exchErr: errors.New("agent_credential_rejected")},
		"launch names another principal": {cred: &auth.AgentCredential{TenantID: nodeTenant, AgentID: "a"}, principal: "spiffe://td/tenant/" + nodeTenant + "/agent/b"},
	} {
		t.Run(name, func(t *testing.T) {
			n := 0
			a := fakeAgent(tc.cred, &n)
			a.SPIFFEID = agentURI
			a.lookup = func(string) (*auth.AgentCredential, error) { return tc.cred, tc.lookupErr }
			if tc.exchErr != nil {
				a.exchange = func(string, auth.AgentCredential) (auth.AgentSigningIdentity, error) {
					return auth.AgentSigningIdentity{}, tc.exchErr
				}
			}
			principal := agentURI
			if tc.principal != "" {
				principal = tc.principal
			}
			_, err := a.Exchange(context.Background(), principal)
			require.Error(t, err)
		})
	}
}

// A credential swapped under the running node for another principal is
// refused at its next exchange: receipts already name the first one.
func TestNodeAgentRefusesAPrincipalThatChangedUnderIt(t *testing.T) {
	n := 0
	a := fakeAgent(&auth.AgentCredential{TenantID: nodeTenant, AgentID: "a"}, &n)
	a.SPIFFEID = "spiffe://td/tenant/" + nodeTenant + "/agent/first"
	_, err := a.Exchange(context.Background(), a.SPIFFEID)
	require.ErrorContains(t, err, "not the")
}

// The node's agent store is its own state directory, 0700, unless the
// operator already named one.
func TestUseAgentStateDirPointsTheStoreAtTheNode(t *testing.T) {
	state := t.TempDir()
	t.Setenv("CILOCK_STATE_DIR", "")
	require.NoError(t, os.Unsetenv("CILOCK_STATE_DIR"))
	require.NoError(t, UseAgentStateDir(state))
	require.Equal(t, filepath.Join(state, "agent"), os.Getenv("CILOCK_STATE_DIR"))
	info, err := os.Stat(filepath.Join(state, "agent"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())

	t.Setenv("CILOCK_STATE_DIR", "/operator/choice")
	require.NoError(t, UseAgentStateDir(state))
	require.Equal(t, "/operator/choice", os.Getenv("CILOCK_STATE_DIR"))
}
