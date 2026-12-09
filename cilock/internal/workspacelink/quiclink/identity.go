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

// Package quiclink carries the workspace link protocol (package workspacelink)
// over QUIC with TLS 1.3 between an agent and a workspace node
// (docs/design/planned/pushgate-compute.md 4.6, 4.9).
//
// Key exchange is restricted to SecP384r1MLKEM1024 and MLKEM1024, and each
// side's TLS certificate key is ML-DSA-65; a peer that offers anything else
// fails the handshake. Certificates are bare self-signed carriers: the trust
// decision is the digest of the key in them. The agent pins the node's digest
// (named in its grant), and the node requires the grant to name the agent's.
package quiclink

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// ALPN is the application protocol both ends must negotiate.
const ALPN = "cilock-workspace-link/1"

// Groups are the only key exchanges the link accepts, in preference order.
var Groups = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024}

// ErrPeer wraps every refusal of a peer's certificate.
var ErrPeer = errors.New("quiclink: peer certificate")

// Identity is one end's ML-DSA-65 key and the certificate that carries it.
type Identity struct {
	Cert   tls.Certificate
	Digest string // lowercase hex SHA-256 of the certificate's SubjectPublicKeyInfo
}

// NewIdentity makes a fresh ML-DSA-65 key. An agent makes one per grant; a
// node makes one at start (the TPM-sealed key replaces this in C8).
func NewIdentity() (*Identity, error) {
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "cilock workspace link"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, k.PublicKey(), k)
	if err != nil {
		return nil, err
	}
	digest, err := peerDigest([][]byte{der})
	if err != nil {
		return nil, err
	}
	return &Identity{Cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, Digest: digest}, nil
}

// peerDigest is the one place a peer's certificate is judged. It takes the
// chain exactly as the handshake delivered it and accepts a single certificate
// whose key is ML-DSA-65, returning the digest of that key. Nothing else in the
// certificate is trusted or read.
func peerDigest(raw [][]byte) (string, error) {
	if len(raw) != 1 {
		return "", fmt.Errorf("%w: want exactly one certificate, got %d", ErrPeer, len(raw))
	}
	cert, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPeer, err)
	}
	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA65() {
		return "", fmt.Errorf("%w: key is %s, want ML-DSA-65", ErrPeer, cert.PublicKeyAlgorithm)
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:]), nil
}
