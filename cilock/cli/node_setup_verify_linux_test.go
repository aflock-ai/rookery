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

//go:build linux

// jade:ring local

package cli

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/aflock-ai/rookery/cilock/internal/nodesetup"
	"github.com/aflock-ai/rookery/cilock/internal/nodestatus"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
)

const (
	vTenant   = "11111111-2222-3333-4444-555555555555"
	vPlatform = "https://platform.example.com"
	vGitoid   = "gitoid:blob:sha256:reg"
	vKey      = "kk22"
)

type verifyTPM struct{ signer crypto.Signer }

func (verifyTPM) EKSHA256(string) (string, string, error) { return "rsa-2048", "ee11", nil }
func (verifyTPM) ReadNodeKey(nodetpm.Blob) (nodestatus.NodeKey, error) {
	return nodestatus.NodeKey{SHA256: vKey, Attributes: []string{"fixedTPM", "sign"}}, nil
}
func (v verifyTPM) NodeSigner(nodetpm.Blob) (crypto.Signer, func(), error) {
	return v.signer, func() {}, nil
}

// verifyRig is a node state directory, a TPM, a self-read answer and an
// exchange answer, each settable.
type verifyRig struct {
	dir      string
	self     nodeevidence.RegistrationSelf
	code     int
	readErr  error
	exchErr  error
	rejected bool
	asked    int
}

func newVerifyRig(t *testing.T, st *nodeenroll.State) *verifyRig {
	t.Helper()
	dir := filepath.Join(testhome.OwnedDir(t), "node")
	require.NoError(t, os.Mkdir(dir, 0o700))
	if st != nil {
		b, err := json.Marshal(st)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "node.json"), b, 0o600))
	}
	return &verifyRig{dir: dir, code: http.StatusOK,
		self: nodeevidence.RegistrationSelf{TenantID: vTenant, KeySHA256: vKey, State: nodeevidence.SelfLive, RegistrationGitoid: vGitoid}}
}

func (r *verifyRig) principal(t *testing.T, expires time.Time) {
	t.Helper()
	store := filepath.Join(r.dir, "agent")
	require.NoError(t, os.MkdirAll(store, 0o700))
	t.Setenv("CILOCK_STATE_DIR", store)
	require.NoError(t, auth.SaveAgent(auth.AgentCredential{PlatformURL: vPlatform, TenantID: vTenant, AgentID: "agent-7",
		RefreshCredential: "r", ExpiresAt: expires}))
}

func (r *verifyRig) state(t *testing.T) (nodesetup.NodeState, error) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	v := nodeVerify{stateDir: r.dir, device: "/dev/tpmrm0",
		open: func(string) (nodestatus.TPM, func(), error) { return verifyTPM{signer: k}, func() {}, nil },
		read: func(context.Context, string, string, crypto.Signer) (int, nodeevidence.RegistrationSelf, error) {
			r.asked++
			return r.code, r.self, r.readErr
		},
		exchange: func(string, auth.AgentCredential) (auth.AgentSigningIdentity, error) {
			return auth.AgentSigningIdentity{}, r.exchErr
		},
		rejected: func(error) bool { return r.rejected },
		now:      time.Now,
	}
	return v.state(context.Background(), nodesetup.Defaults{
		Platform: nodesetup.Choice{Value: vPlatform}, Tenant: nodesetup.Choice{Value: vTenant}})
}

var recorded = &nodeenroll.State{RegistrationGitoid: vGitoid, TenantID: vTenant}

// #15242: approved, registered, principal accepted.
func TestVerifyNodeAllLive(t *testing.T) {
	r := newVerifyRig(t, recorded)
	r.principal(t, time.Now().Add(time.Hour))
	st, err := r.state(t)
	require.NoError(t, err)
	require.Equal(t, nodesetup.NodeState{Recorded: true, Registration: "live", Gitoid: vGitoid, PrincipalID: "agent-7", PrincipalLive: true}, st)
}

// No node.json, or one that names no registration in this tenant, asks
// nothing: there is nothing recorded to ask about.
func TestVerifyNodeNothingRecorded(t *testing.T) {
	for name, st := range map[string]*nodeenroll.State{
		"absent":       nil,
		"incomplete":   {TenantID: vTenant},
		"other tenant": {RegistrationGitoid: vGitoid, TenantID: "99999999-2222-3333-4444-555555555555"},
	} {
		r := newVerifyRig(t, st)
		got, err := r.state(t)
		require.NoError(t, err, name)
		require.False(t, got.Recorded, name)
		require.Zero(t, r.asked, name)
	}
}

// A self-read that fails, answers non-200, or cannot be decoded is an error.
func TestVerifyNodeRefusesAnUnreadableSelfRead(t *testing.T) {
	r := newVerifyRig(t, recorded)
	r.readErr = errors.New("connection refused")
	_, err := r.state(t)
	require.ErrorContains(t, err, "connection refused")

	r = newVerifyRig(t, recorded)
	r.code = http.StatusServiceUnavailable
	_, err = r.state(t)
	require.ErrorContains(t, err, "503")

	r = newVerifyRig(t, recorded)
	r.code = http.StatusUnauthorized
	_, err = r.state(t)
	require.Error(t, err, "a key the platform cannot prove contradicts node.json")
}

// A registration that is not live is reported with its state; nothing about
// the principal is asked.
func TestVerifyNodeReportsARegistrationThatIsNotLive(t *testing.T) {
	r := newVerifyRig(t, recorded)
	r.self.State, r.self.RegistrationGitoid = nodeevidence.SelfRevoked, ""
	st, err := r.state(t)
	require.NoError(t, err)
	require.Equal(t, "revoked", st.Registration)
	require.False(t, st.PrincipalLive)

	r = newVerifyRig(t, recorded)
	r.self.RegistrationGitoid = "gitoid:blob:sha256:other"
	st, err = r.state(t)
	require.NoError(t, err)
	require.Equal(t, "differs", st.Registration)
}

// The principal is live only when it is present, unexpired and accepted; a
// refusal is "not live", an exchange that cannot be read is an error.
func TestVerifyNodePrincipal(t *testing.T) {
	r := newVerifyRig(t, recorded)
	st, err := r.state(t)
	require.NoError(t, err)
	require.False(t, st.PrincipalLive)
	require.Contains(t, st.PrincipalWhy, "no principal")

	r = newVerifyRig(t, recorded)
	r.principal(t, time.Now().Add(-time.Minute))
	st, err = r.state(t)
	require.NoError(t, err)
	require.False(t, st.PrincipalLive)
	require.Contains(t, st.PrincipalWhy, "expired")

	r = newVerifyRig(t, recorded)
	r.principal(t, time.Now().Add(time.Hour))
	r.exchErr, r.rejected = errors.New("not accepted"), true
	st, err = r.state(t)
	require.NoError(t, err)
	require.False(t, st.PrincipalLive)
	require.Contains(t, st.PrincipalWhy, "refused")

	r = newVerifyRig(t, recorded)
	r.principal(t, time.Now().Add(time.Hour))
	r.exchErr = errors.New("i/o timeout")
	_, err = r.state(t)
	require.ErrorContains(t, err, "i/o timeout")
}
