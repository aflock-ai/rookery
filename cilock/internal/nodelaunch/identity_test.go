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

package nodelaunch

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/stretchr/testify/require"
)

const testNodeID = "spiffe://agents.testifysec.dev/tenant/9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a/node/7d1c5a52-0000-4000-8000-000000000002"

// leafFor is a signer whose certificate names testNodeID and certifies key's
// public half, signing with signWith.
func leafFor(t *testing.T, key *ecdsa.PublicKey, signWith *ecdsa.PrivateKey) cryptoutil.Signer {
	t.Helper()
	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	u, err := url.Parse(testNodeID)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"}, URIs: []*url.URL{u},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(10 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key, ca)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	s, err := cryptoutil.NewX509Signer(cryptoutil.NewECDSASigner(signWith, crypto.SHA256), cert, nil, nil)
	require.NoError(t, err)
	return s
}

// A node that holds no leaf launches nothing: refused as node-identity before
// the unit starts, so no receipt is built, signed or uploaded.
func TestNoLeafRefusesTheLaunchBeforeTheUnitStarts(t *testing.T) {
	rig := newReceiptRig(t)
	rig.s.Identity = func(context.Context) error { return errors.New("the platform refused the node credential exchange") }
	res := rig.handle()
	require.NotNil(t, res.Refusal)
	require.Equal(t, CodeNodeIdentity, res.Refusal.Code)
	require.Contains(t, res.Refusal.Message, "node SPIFFE leaf")
	require.Equal(t, []int{0, 0}, []int{rig.units.started, rig.units.killed}, "nothing started, so nothing to kill")
	require.Zero(t, rig.up.calls)
	require.NotEqual(t, CodeReceipt, res.Refusal.Code, "distinct from the receipt and node-signer-* refusals")
}

// With a leaf, the receipt is signed through it: the signature carries the
// leaf certificate, verifies under the node key, and the node-key subject is
// still the TPM key.
func TestReceiptCarriesTheNodeLeaf(t *testing.T) {
	rig := newReceiptRig(t)
	leaf := leafFor(t, &rig.node.PublicKey, rig.node)
	rig.r.Leaf = func(context.Context) (cryptoutil.Signer, error) { return leaf, nil }
	rig.s.Identity = func(context.Context) error { return nil }
	res := rig.handle()
	_, _ = verified(t, rig, res)
	raw, err := base64.StdEncoding.DecodeString(res.ReceiptDSSEB64)
	require.NoError(t, err)
	var e dsse.Envelope
	require.NoError(t, json.Unmarshal(raw, &e))
	require.Len(t, e.Signatures, 1)
	require.NotEmpty(t, e.Signatures[0].Certificate, "the receipt signature carries the leaf")
	require.Equal(t, string(pemOf(leaf)), string(e.Signatures[0].Certificate))
}

// A leaf for another key, or none at all, refuses the receipt and kills the
// unit: the node-key subject and the certificate must be one key.
func TestAReceiptLeafMustCertifyTheNodeKey(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for name, leaf := range map[string]func(*receiptRig) (cryptoutil.Signer, error){
		"a leaf for another key": func(*receiptRig) (cryptoutil.Signer, error) { return leafFor(t, &other.PublicKey, other), nil },
		"no leaf":                func(*receiptRig) (cryptoutil.Signer, error) { return nil, errors.New("exchange refused") },
		"a signer with no certificate": func(rig *receiptRig) (cryptoutil.Signer, error) {
			return cryptoutil.NewECDSASigner(rig.node, crypto.SHA256), nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			rig := newReceiptRig(t)
			rig.r.Leaf = func(context.Context) (cryptoutil.Signer, error) { return leaf(rig) }
			res := rig.handle()
			require.NotNil(t, res.Refusal)
			require.Equal(t, CodeReceipt, res.Refusal.Code)
			require.Zero(t, rig.up.calls, "an unsigned-by-leaf receipt is never uploaded")
			require.Equal(t, 1, rig.units.killed)
		})
	}
}

func pemOf(s cryptoutil.Signer) []byte {
	v, _ := s.Verifier()
	b, _ := v.Bytes()
	return b
}
