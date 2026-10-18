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

package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

type anchorTestCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func anchorTestIssue(t *testing.T, cn string, isCA bool, eku []x509.ExtKeyUsage, notBefore, notAfter time.Time, parent *anchorTestCert) anchorTestCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: notAfter,
		IsCA: isCA, BasicConstraintsValid: true, ExtKeyUsage: eku, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if isCA {
		tpl.KeyUsage = x509.KeyUsageCertSign
	}
	signer, signerKey := tpl, key
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return anchorTestCert{cert: cert, key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

// TestRequireTSAChainAnchored_AdmitsTheShapesThePlatformServes: the refusals
// are covered from the verify side; these are the legitimate shapes that must
// keep working, including a TSA leaf that has since expired (old timestamps
// stay verifiable) and a TSA under an intermediate CA.
func TestRequireTSAChainAnchored_AdmitsTheShapesThePlatformServes(t *testing.T) {
	now := time.Now()
	tsaEKU := []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}
	root := anchorTestIssue(t, "Root CA", true, nil, now.Add(-48*time.Hour), now.Add(48*time.Hour), nil)
	fulcio := anchorTestIssue(t, "Fulcio CA", true, nil, now.Add(-time.Hour), now.Add(time.Hour), &root)
	bundle := fulcio.pem + root.pem

	leaf := anchorTestIssue(t, "TSA", false, tsaEKU, now.Add(-time.Hour), now.Add(time.Hour), &root)
	expired := anchorTestIssue(t, "TSA", false, tsaEKU, now.Add(-24*time.Hour), now.Add(-23*time.Hour), &root)
	inter := anchorTestIssue(t, "TSA CA", true, nil, now.Add(-time.Hour), now.Add(time.Hour), &root)
	underInter := anchorTestIssue(t, "TSA", false, tsaEKU, now.Add(-time.Minute), now.Add(time.Hour), &inter)
	// Backdated: the leaf's NotBefore precedes its issuer's. The path is
	// valid from the issuer's NotBefore on, so it anchors.
	backdated := anchorTestIssue(t, "TSA", false, tsaEKU, now.Add(-2*time.Hour), now.Add(time.Hour), &inter)
	// The same for an intermediate backdated before the root.
	lateRoot := anchorTestIssue(t, "Late Root CA", true, nil, now.Add(-time.Hour), now.Add(48*time.Hour), nil)
	earlyInter := anchorTestIssue(t, "TSA CA", true, nil, now.Add(-3*time.Hour), now.Add(time.Hour), &lateRoot)
	underEarly := anchorTestIssue(t, "TSA", false, tsaEKU, now.Add(-2*time.Hour), now.Add(time.Hour), &earlyInter)
	bundle += lateRoot.pem

	for name, chain := range map[string]string{
		"leaf + root":                            leaf.pem + root.pem,
		"leaf only":                              leaf.pem,
		"root only":                              root.pem,
		"expired leaf + root":                    expired.pem + root.pem,
		"leaf + intermediate + root":             underInter.pem + inter.pem + root.pem,
		"leaf backdated before its issuer":       backdated.pem + inter.pem + root.pem,
		"intermediate backdated before its root": underEarly.pem + earlyInter.pem + lateRoot.pem,
	} {
		if err := requireTSAChainAnchored([]byte(chain), []byte(bundle)); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}

	// And the anchor set is the bundle's self-signed roots only: the Fulcio
	// CA in the bundle is not an anchor, so a TSA it issued is refused.
	byFulcio := anchorTestIssue(t, "TSA", false, tsaEKU, now.Add(-time.Minute), now.Add(time.Hour), &fulcio)
	if err := requireTSAChainAnchored([]byte(byFulcio.pem), []byte(fulcio.pem)); !errors.Is(err, ErrTSAChainNotAnchored) {
		t.Errorf("a bundle with no self-signed root must anchor nothing, got %v", err)
	}
	if err := requireTSAChainAnchored([]byte(leaf.pem+root.pem), nil); !errors.Is(err, ErrTSAChainNotAnchored) {
		t.Errorf("an empty bundle must anchor nothing, got %v", err)
	}
	if err := requireTSAChainAnchored(nil, []byte(bundle)); !errors.Is(err, ErrTSAChainNotAnchored) {
		t.Errorf("an empty chain must be refused, got %v", err)
	}
}
