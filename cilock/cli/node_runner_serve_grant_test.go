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

package cli

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/buildergrant"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle/bundletest"
	"github.com/sigstore/fulcio/pkg/certificate"
	"github.com/stretchr/testify/require"
)

const (
	rsIssuer   = "https://platform.example/fulcio/oidc"
	rsPlatform = "judge-internal@testifysec.com"
	rsTenant   = "0b3d1e27-0000-4000-8000-000000000001"
	rsNodeID   = "spiffe://platform.example/tenant/" + rsTenant + "/node/7d1c5a52-0000-4000-8000-000000000002"
)

var rsRegistration = "gitoid:blob:sha256:" + strings.Repeat("ab", 32)

// rsPKI is a test platform: a root that issues signing leaves, and a real RFC 3161 TSA.
type rsPKI struct {
	root *x509.Certificate
	key  *ecdsa.PrivateKey
	tsa  *bundletest.TSA
}

func newRSPKI(t *testing.T) rsPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test platform root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return rsPKI{root: root, key: key, tsa: bundletest.NewTSA(t)}
}

func (p rsPKI) sign(t *testing.T, payload []byte, email string) dsse.Envelope {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	exts, err := certificate.Extensions{Issuer: rsIssuer}.Render()
	require.NoError(t, err)
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"}, EmailAddresses: []string{email},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute), ExtraExtensions: exts,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.root, &key.PublicKey, p.key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	s, err := cryptoutil.NewX509Signer(cryptoutil.NewECDSASigner(key, crypto.SHA256), leaf, nil, []*x509.Certificate{p.root})
	require.NoError(t, err)
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload), dsse.SignWithSigners(s), dsse.SignWithTimestampers(p.tsa))
	require.NoError(t, err)
	return env
}

// grant is the envelope the platform serves: the person's signature and the platform's countersignature (P2 §7.2),
// or for a revocation the platform's alone.
func (p rsPKI) grant(t *testing.T, revoked bool) []byte {
	t.Helper()
	pred := nodeevidence.NodeBuilderGrant{
		GrantID: "5e6f7a8b-9c0d-4e1f-a2b3-c4d5e6f7a8b9", TenantID: rsTenant, NodeID: rsNodeID, Pool: "prod-gitlab",
		CIKind: "gitlab", CIInstanceURL: "https://gitlab.courts-demo.internal", RunnerIDs: []string{"2"},
		RunnerConfigSHA256: strings.Repeat("c", 64), RefAllowlist: []string{"refs/heads/main"},
		GrantedAt: time.Now().UTC().Add(-time.Hour).Truncate(time.Second), GrantedBy: "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
		GrantedAAL: "aal2", GrantedAttestation: nodeevidence.GrantAttestationAdminOwnedRunner,
	}
	if revoked {
		at := time.Now().UTC().Truncate(time.Second)
		pred.RevokedAt, pred.RevokedReason = &at, "runner host retired"
	}
	raw, err := nodeevidence.NewNodeBuilderGrantStatement(rsRegistration, pred)
	require.NoError(t, err)
	env := p.sign(t, raw, rsPlatform)
	if !revoked {
		person := p.sign(t, raw, "admin@courts.example")
		env.Signatures = append(person.Signatures, env.Signatures...)
	}
	out, err := json.Marshal(env)
	require.NoError(t, err)
	return out
}

func writePEM(t *testing.T, path string, certs ...*x509.Certificate) string {
	t.Helper()
	var b bytes.Buffer
	for _, c := range certs {
		require.NoError(t, pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	require.NoError(t, os.WriteFile(path, b.Bytes(), 0o600))
	return path
}

// files writes the statement and the trust as an e2e harness would, and names them in runner-serve's flags.
func (p rsPKI) files(t *testing.T, envelope []byte) runnerServeGrant {
	t.Helper()
	dir := t.TempDir()
	statement := filepath.Join(dir, "grant.json")
	require.NoError(t, os.WriteFile(statement, envelope, 0o600))
	return runnerServeGrant{
		Statement: statement, Root: writePEM(t, filepath.Join(dir, "root.pem"), p.root),
		TSA: writePEM(t, filepath.Join(dir, "tsa.pem"), p.tsa.Root), Registration: rsRegistration, Tenant: rsTenant,
		NodeID: rsNodeID, Signer: rsPlatform, Issuer: rsIssuer,
	}
}

func held(t *testing.T, g runnerServeGrant) (bool, string) {
	t.Helper()
	trust, fetch, err := g.load()
	require.NoError(t, err)
	require.NotNil(t, trust)
	var h buildergrant.Holder
	_ = h.Refresh(context.Background(), fetch, *trust)
	_, ok, why := h.Current()
	return ok, why
}

func TestRunnerServeGrant_FlagsComeTogetherOrNotAtAll(t *testing.T) {
	trust, fetch, err := runnerServeGrant{}.load()
	require.NoError(t, err)
	require.Nil(t, trust, "no grant flags: no grant, as before")
	require.Nil(t, fetch)

	full := newRSPKI(t).files(t, []byte("{}"))
	for name, blank := range map[string]func(*runnerServeGrant){
		"statement": func(g *runnerServeGrant) { g.Statement = "" }, "root": func(g *runnerServeGrant) { g.Root = "" },
		"tsa": func(g *runnerServeGrant) { g.TSA = "" }, "registration": func(g *runnerServeGrant) { g.Registration = "" },
		"tenant": func(g *runnerServeGrant) { g.Tenant = "" }, "node": func(g *runnerServeGrant) { g.NodeID = "" },
		"signer": func(g *runnerServeGrant) { g.Signer = "" }, "issuer": func(g *runnerServeGrant) { g.Issuer = "" },
	} {
		g := full
		blank(&g)
		_, _, err = g.load()
		require.Error(t, err, "without --grant-%s", name)
	}
	g := full
	g.Root = filepath.Join(t.TempDir(), "empty.pem")
	require.NoError(t, os.WriteFile(g.Root, nil, 0o600))
	_, _, err = g.load()
	require.Error(t, err, "a root file with no certificate")
}

func TestRunnerServeGrant_HoldsTheGrantItsFilesVerify(t *testing.T) {
	p := newRSPKI(t)
	ok, why := held(t, p.files(t, p.grant(t, false)))
	require.True(t, ok, why)
}

// The identity flags are compared, never trusted: each mismatch is refused by G5 exactly as a real node's would be.
func TestRunnerServeGrant_RefusesWhatG5Refuses(t *testing.T) {
	p, other := newRSPKI(t), newRSPKI(t)
	good := p.grant(t, false)
	for name, edit := range map[string]func(*runnerServeGrant){
		"another root":            func(g *runnerServeGrant) { g.Root = writePEM(t, g.Root, other.root) },
		"another TSA":             func(g *runnerServeGrant) { g.TSA = writePEM(t, g.TSA, other.tsa.Root) },
		"another registration":    func(g *runnerServeGrant) { g.Registration = "gitoid:blob:sha256:" + strings.Repeat("cd", 32) },
		"another tenant":          func(g *runnerServeGrant) { g.Tenant = "0b3d1e27-0000-4000-8000-000000000009" },
		"another node":            func(g *runnerServeGrant) { g.NodeID = strings.Replace(rsNodeID, "000000000002", "000000000003", 1) },
		"another platform signer": func(g *runnerServeGrant) { g.Signer = "someone@platform.example" },
		"no statement file":       func(g *runnerServeGrant) { g.Statement = filepath.Join(filepath.Dir(g.Statement), "absent.json") },
	} {
		g := p.files(t, good)
		edit(&g)
		ok, why := held(t, g)
		require.False(t, ok, name)
		require.Equal(t, buildergrant.ReasonUnreadable, why, name)
	}

	ok, why := held(t, p.files(t, p.grant(t, true)))
	require.False(t, ok, "a revocation is not a grant")
	require.Equal(t, buildergrant.ReasonNone, why)
}

// One holder across refreshes, as runner-serve runs it: a grant it held does not outlive the file that replaced it.
func TestRunnerServeGrant_ARefreshDropsWhatTheFileNoLongerHolds(t *testing.T) {
	p := newRSPKI(t)
	g := p.files(t, p.grant(t, false))
	trust, fetch, err := g.load()
	require.NoError(t, err)
	var h buildergrant.Holder
	require.NoError(t, h.Refresh(context.Background(), fetch, *trust))
	_, ok, why := h.Current()
	require.True(t, ok, why)

	require.NoError(t, os.WriteFile(g.Statement, p.grant(t, true), 0o600))
	_ = h.Refresh(context.Background(), fetch, *trust)
	_, ok, why = h.Current()
	require.False(t, ok, "the signed revocation replaced the grant")
	require.Equal(t, buildergrant.ReasonNone, why)

	require.NoError(t, os.WriteFile(g.Statement, p.grant(t, false), 0o600))
	require.NoError(t, h.Refresh(context.Background(), fetch, *trust))
	require.NoError(t, os.Remove(g.Statement))
	_ = h.Refresh(context.Background(), fetch, *trust)
	_, ok, why = h.Current()
	require.False(t, ok, "a statement file that cannot be read leaves nothing held")
	require.Equal(t, buildergrant.ReasonUnreadable, why)
}

func TestStartTestGrant_SaysWhatItHolds(t *testing.T) {
	h, state := startTestGrant(context.Background(), nil, nil, io.Discard)
	require.Nil(t, h)
	require.Equal(t, "no grant", state)

	p := newRSPKI(t)
	trust, fetch, err := p.files(t, p.grant(t, false)).load()
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h, state = startTestGrant(ctx, trust, fetch, io.Discard)
	require.Equal(t, "test grant 5e6f7a8b-9c0d-4e1f-a2b3-c4d5e6f7a8b9 verified", state)
	_, ok, _ := h.Current()
	require.True(t, ok)
}

// runner-serve's matcher reads the grant the holder holds now, not one copied at start.
func TestRunnerServeJobs_TheMatcherReadsTheHeldGrant(t *testing.T) {
	j := runnerServeJobs(nil, []string{"infra"})
	require.Nil(t, j.Grant, "no grant flags: no grant")
	require.True(t, j.InfraNetworks["infra"])

	p := newRSPKI(t)
	g := p.files(t, p.grant(t, false))
	trust, fetch, err := g.load()
	require.NoError(t, err)
	var h buildergrant.Holder
	require.NoError(t, h.Refresh(context.Background(), fetch, *trust))
	j = runnerServeJobs(&h, nil)
	require.NotNil(t, j.Grant)
	st, ok, why := j.Grant()
	require.True(t, ok, why)
	require.Equal(t, "5e6f7a8b-9c0d-4e1f-a2b3-c4d5e6f7a8b9", st.Predicate.GrantID)

	require.NoError(t, os.WriteFile(g.Statement, p.grant(t, true), 0o600))
	_ = h.Refresh(context.Background(), fetch, *trust)
	_, ok, why = j.Grant()
	require.False(t, ok, "a revocation the holder read reaches the matcher")
	require.Equal(t, buildergrant.ReasonNone, why)
}
