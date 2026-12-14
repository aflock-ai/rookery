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

package cievidence

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/stretchr/testify/require"
)

const (
	agent    = "spiffe://platform.example/tenant/t/agent/a1"
	nonce    = "run-0123456789abcdef0123456789abcdef"
	commitA  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	commitB  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	runType  = "https://aflock.ai/attestations/command-run/v0.2"
	envType  = "https://aflock.ai/attestations/environment/v0.1"
	collType = "https://aflock.ai/attestation-collection/v0.1"
)

var argv = []string{"make", "test"}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T, name string, parent *testCA) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	signer, signKey := tpl, key
	if parent != nil {
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &key.PublicKey, signKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return testCA{cert, key}
}

// signer mints a leaf under ca carrying uris, and a signer for it.
func (ca testCA) signer(t *testing.T, uris ...string) cryptoutil.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(10 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	for _, u := range uris {
		pu, err := url.Parse(u)
		require.NoError(t, err)
		tpl.URIs = append(tpl.URIs, pu)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	s, err := cryptoutil.NewSigner(key, cryptoutil.SignWithCertificate(leaf), cryptoutil.SignWithRoots([]*x509.Certificate{ca.cert}), cryptoutil.SignWithHash(crypto.SHA256))
	require.NoError(t, err)
	return s
}

// coll describes one collection to sign. The zero value of each field is the
// good one for want(): mutate one field per case.
type coll struct {
	statementType string
	payloadType   string
	predicateType string
	step          string
	nonceVar      string // the variable the environment attestation records the nonce under
	nonce         string
	commit        string
	cmds          [][]string
	runTypes      []string   // command-run attestation types, one per cmd; default runType
	extraNonce    string     // a second environment attestation with this nonce
	extraCommit   string     // a second git attestation with this commit
	cosigners     [][]string // the URIs of further signers, in order after the first
	noTimestamp   bool
	uris          []string
}

func good() coll {
	return coll{statementType: "https://in-toto.io/Statement/v1", payloadType: "application/vnd.in-toto+json", predicateType: collType, step: "unit", nonceVar: NonceVariable, nonce: nonce, commit: commitA,
		cmds: [][]string{argv}, uris: []string{agent}}
}

func want() Want { return Want{Signer: agent, Step: "unit", Nonce: nonce, Commit: commitA, Argv: argv} }

func (c coll) sign(t *testing.T, ca testCA, now time.Time) []byte {
	t.Helper()
	var atts []string
	if c.nonce != "" {
		atts = append(atts, `{"type":"`+envType+`","attestation":{"variables":{"`+c.nonceVar+`":"`+c.nonce+`"}}}`)
	}
	if c.commit != "" {
		atts = append(atts, `{"type":"`+gitType+`","attestation":{"commithash":"`+c.commit+`"}}`)
	}
	if c.extraNonce != "" {
		atts = append(atts, `{"type":"`+envType+`","attestation":{"variables":{"`+NonceVariable+`":"`+c.extraNonce+`"}}}`)
	}
	if c.extraCommit != "" {
		atts = append(atts, `{"type":"`+gitType+`","attestation":{"commithash":"`+c.extraCommit+`"}}`)
	}
	for i, cmd := range c.cmds {
		ty := runType
		if i < len(c.runTypes) {
			ty = c.runTypes[i]
		}
		b, err := json.Marshal(cmd)
		require.NoError(t, err)
		atts = append(atts, `{"type":"`+ty+`","attestation":{"cmd":`+string(b)+`,"exitcode":3}}`)
	}
	atts = append(atts, `{"type":"https://example.com/other/v1","attestation":{"variables":["an","array"],"cmd":"a string"}}`)
	payload := `{"_type":"` + c.statementType + `","predicateType":"` + c.predicateType + `","predicate":{"name":"` + c.step + `","attestations":[` + strings.Join(atts, ",") + `]}}`
	signers := make([]cryptoutil.Signer, 0, 1+len(c.cosigners))
	signers = append(signers, ca.signer(t, c.uris...))
	for _, u := range c.cosigners {
		signers = append(signers, ca.signer(t, u...))
	}
	opts := []dsse.SignOption{dsse.SignWithSigners(signers...)}
	if !c.noTimestamp {
		opts = append(opts, dsse.SignWithTimestampers(timestamp.FakeTimestamper{T: now}))
	}
	env, err := dsse.Sign(c.payloadType, bytes.NewReader([]byte(payload)), opts...)
	require.NoError(t, err)
	raw, err := json.Marshal(env)
	require.NoError(t, err)
	return raw
}

func trustOf(ca testCA, now time.Time) Trust {
	return Trust{Roots: []*x509.Certificate{ca.cert}, Timestampers: []timestamp.TimestampVerifier{timestamp.FakeTimestamper{T: now}}}
}

func TestVerifyAdmitsTheEnrolledAgentsCollectionForThisRun(t *testing.T) {
	ca, now := newCA(t, "root", nil), time.Now()
	raw := good().sign(t, ca, now)
	require.NoError(t, Verify(raw, trustOf(ca, now), want()))
	code, ok := CollectionExitCode(raw)
	require.True(t, ok)
	require.Equal(t, 3, code)
}

// Every dimension Verify depends on is varied alone, and each variation is refused.
func TestVerifyRefusesEachDimension(t *testing.T) {
	ca, now := newCA(t, "root", nil), time.Now()
	tr := trustOf(ca, now)
	cases := map[string]func(*coll){
		"another predicate type":           func(c *coll) { c.predicateType = "https://example.com/not-a-collection" },
		"another statement type":           func(c *coll) { c.statementType = "https://in-toto.io/Statement/v0.1" },
		"no statement type":                func(c *coll) { c.statementType = "" },
		"another payload type":             func(c *coll) { c.payloadType = "application/json" },
		"another step":                     func(c *coll) { c.step = "lint" },
		"another run's nonce":              func(c *coll) { c.nonce = "run-ffffffffffffffffffffffffffffffff" },
		"no environment attestation":       func(c *coll) { c.nonce = "" },
		"the nonce under another variable": func(c *coll) { c.nonceVar = "OTHER" },
		"another commit":                   func(c *coll) { c.commit = commitB },
		"no git attestation":               func(c *coll) { c.commit = "" },
		"another command":                  func(c *coll) { c.cmds = [][]string{{"true"}} },
		"a prefix of the command":          func(c *coll) { c.cmds = [][]string{{"make"}} },
		"two command runs":                 func(c *coll) { c.cmds = [][]string{argv, {"true"}} },
		"no command run":                   func(c *coll) { c.cmds = nil },
		"another agent":                    func(c *coll) { c.uris = []string{"spiffe://platform.example/tenant/t/agent/other"} },
		"a certificate naming two":         func(c *coll) { c.uris = []string{agent, "spiffe://platform.example/other"} },
		"no spiffe identity":               func(c *coll) { c.uris = nil },
		"no timestamp":                     func(c *coll) { c.noTimestamp = true },
		"a second git attestation":         func(c *coll) { c.extraCommit = commitB },
		"the same commit twice":            func(c *coll) { c.extraCommit = commitA },
		"a second environment record":      func(c *coll) { c.extraNonce = "run-ffffffffffffffffffffffffffffffff" },
		"a cosignature by another agent":   func(c *coll) { c.cosigners = [][]string{{"spiffe://platform.example/tenant/t/agent/other"}} },
		"another agent first, then ours": func(c *coll) {
			c.uris, c.cosigners = []string{"spiffe://platform.example/tenant/t/agent/other"}, [][]string{{agent}}
		},
	}
	for _, ty := range []string{
		"https://evil.example/attestations/command-run/v0.2", runType + "/x", "https://aflock.ai/attestations/command-run/v0.1",
		"https://aflock.ai/attestations/command-run/v0.3", "x" + runType, runType + "x", "https://aflock.ai/attestations/Command-Run/v0.2",
	} {
		cases["look-alike "+ty+" alone"] = func(c *coll) { c.runTypes = []string{ty} }
		cases["look-alike "+ty+" beside the real one"] = func(c *coll) { c.cmds, c.runTypes = [][]string{argv, argv}, []string{runType, ty} }
	}
	for name, mut := range cases {
		c := good()
		mut(&c)
		raw := c.sign(t, ca, now)
		require.ErrorIs(t, Verify(raw, tr, want()), ErrUnverified, name)
	}
}

// Every field of Want is required: an empty one is never read as "any".
func TestVerifyRefusesAnIncompleteWant(t *testing.T) {
	ca, now := newCA(t, "root", nil), time.Now()
	raw, tr := good().sign(t, ca, now), trustOf(ca, now)
	for name, mut := range map[string]func(*Want){
		"no signer": func(w *Want) { w.Signer = "" },
		"no step":   func(w *Want) { w.Step = "" },
		"no nonce":  func(w *Want) { w.Nonce = "" },
		"no commit": func(w *Want) { w.Commit = "" },
		"no argv":   func(w *Want) { w.Argv = nil },
	} {
		w := want()
		mut(&w)
		require.ErrorIs(t, Verify(raw, tr, w), ErrUnverified, name)
	}
	require.ErrorIs(t, Verify(raw, Trust{}, want()), ErrUnverified, "no trust")
	require.ErrorIs(t, Verify(raw, Trust{Roots: tr.Roots}, want()), ErrUnverified, "no timestamp authority")
}

func TestVerifyRefusesWhatIsNotAGoodSignature(t *testing.T) {
	ca, now := newCA(t, "root", nil), time.Now()
	raw, tr := good().sign(t, ca, now), trustOf(ca, now)

	other := newCA(t, "other root", nil)
	forged := good().sign(t, other, now)
	require.ErrorIs(t, Verify(forged, tr, want()), ErrUnverified, "the right identity under a CA the platform does not trust")

	var env dsse.Envelope
	require.NoError(t, json.Unmarshal(raw, &env))
	env.Signatures[0].Signature[0] ^= 0xff
	bad, err := json.Marshal(env)
	require.NoError(t, err)
	require.ErrorIs(t, Verify(bad, tr, want()), ErrUnverified, "a corrupted signature")

	for name, in := range map[string][]byte{
		"empty": nil, "not json": []byte("x"), "no signatures": []byte(`{"payload":"e30=","payloadType":"x","signatures":[]}`),
		"too large": bytes.Repeat([]byte(" "), maxEnvelope+1),
	} {
		require.ErrorIs(t, Verify(in, tr, want()), ErrUnverified, name)
	}
}

func TestCollectionExitCodeReadsOnlyTheOneRealCommandRun(t *testing.T) {
	ca, now := newCA(t, "root", nil), time.Now()
	for name, c := range map[string]coll{
		"none": func() coll { c := good(); c.cmds = nil; return c }(),
		"two":  func() coll { c := good(); c.cmds = [][]string{argv, argv}; return c }(),
		"look-alike": func() coll {
			c := good()
			c.runTypes = []string{"https://aflock.ai/attestations/command-run/v0.1"}
			return c
		}(),
	} {
		if _, ok := CollectionExitCode(c.sign(t, ca, now)); ok {
			t.Errorf("%s: an exit code was read", name)
		}
	}
	if _, ok := CollectionExitCode([]byte("not json")); ok {
		t.Error("an exit code was read from bytes that are not an envelope")
	}
}

func pemOf(certs ...*x509.Certificate) []byte {
	b := make([]byte, 0, 1024*len(certs))
	for _, c := range certs {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return b
}

// A root is a self-signed CA whose own key verifies it; an intermediate under it
// and a certificate merely named like its issuer are not roots.
func TestTrustBundleSplitsRootsFromIntermediates(t *testing.T) {
	root := newCA(t, "root", nil)
	inter := newCA(t, "intermediate", &root)
	certs, err := parseCerts(pemOf(root.cert, inter.cert))
	require.NoError(t, err)
	roots, inters := rootsAndIntermediates(certs)
	require.Len(t, roots, 1)
	require.Equal(t, root.cert.Raw, roots[0].Raw)
	require.Len(t, inters, 1)
	require.Equal(t, inter.cert.Raw, inters[0].Raw)

	// A rollover: the root's name on a certificate signed by another key.
	other := newCA(t, "other", nil)
	tpl := *root.cert
	tpl.SerialNumber = big.NewInt(99)
	der, err := x509.CreateCertificate(rand.Reader, &tpl, root.cert, &other.key.PublicKey, root.key)
	require.NoError(t, err)
	rollover, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots, _ = rootsAndIntermediates([]*x509.Certificate{rollover})
	require.Empty(t, roots, "a certificate whose own key does not verify it is not a root")

	for name, in := range map[string][]byte{
		"empty":                         nil,
		"not a cert":                    pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}),
		"garbled cert":                  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}),
		"no pem blocks":                 []byte("hello"),
		"a cert then a truncated block": append(pemOf(newCA(t, "root", nil).cert), []byte("-----BEGIN CERTIFICATE-----\nMIIB")...),
	} {
		_, err := parseCerts(in)
		require.Error(t, err, name)
	}
}

func TestNonceSubjectNamesTheRun(t *testing.T) {
	require.Equal(t, "cilockd-run:"+nonce, NonceSubject(nonce))
}
