// jade:ring local
//
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package piv

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

func TestSelectReader(t *testing.T) {
	noCard := errors.New("no card")
	probe := func(withPIV ...string) func(string) error {
		return func(r string) error {
			for _, w := range withPIV {
				if w == r {
					return nil
				}
			}
			return noCard
		}
	}
	for _, tc := range []struct {
		name    string
		readers []string
		probe   func(string) error
		want    string
		wantErr string
	}{
		{name: "cac in a generic reader", readers: []string{"Identiv uTrust 3700 F"}, probe: probe("Identiv uTrust 3700 F"), want: "Identiv uTrust 3700 F"},
		{name: "card present wins over an empty yubikey-named reader", readers: []string{"Yubico YubiKey OTP+FIDO", "HID OMNIKEY 3121"}, probe: probe("HID OMNIKEY 3121"), want: "HID OMNIKEY 3121"},
		{name: "two PIV cards is ambiguous, never a guess", readers: []string{"Yubico YubiKey CCID", "HID OMNIKEY 3121"}, probe: probe("Yubico YubiKey CCID", "HID OMNIKEY 3121"), wantErr: "more than one"},
		{name: "readers but no PIV card", readers: []string{"HID OMNIKEY 3121"}, probe: probe(), wantErr: "no PIV card"},
		{name: "a reader that could not be probed is never skipped", readers: []string{"Yubico YubiKey CCID", "HID OMNIKEY 3121"}, probe: func(r string) error {
			if r == "HID OMNIKEY 3121" {
				return errors.New("sharing violation")
			}
			return nil
		}, wantErr: "could not probe"},
		{name: "no readers", probe: probe(), wantErr: "no smart card readers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectReader(tc.readers, tc.probe, func(err error) bool { return errors.Is(err, noCard) })
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("selectReader = (%q, %v), want %q", got, err, tc.want)
			}
		})
	}
}

// pssRecordingSigner is a software RSA key standing in for a CAC's slot 9c. It
// records the options the adapter handed the card.
type pssRecordingSigner struct {
	priv *rsa.PrivateKey
	opts crypto.SignerOpts
}

func (s *pssRecordingSigner) Public() crypto.PublicKey { return &s.priv.PublicKey }
func (s *pssRecordingSigner) Sign(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	s.opts = o
	if r == nil {
		// The vendored PSS path draws its salt from r; nil would panic there.
		return nil, errors.New("no randomness source for the PSS salt")
	}
	return s.priv.Sign(r, d, o)
}

// A CAC's Digital Signature key is RSA. The adapter signs RSASSA-PSS so the
// signature verifies with cryptoutil's default RSA verifier, the one a
// verifier builds from the embedded slot certificate.
func TestHardwareSigner_RSASignsPSS(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	hw := &pssRecordingSigner{priv: priv}
	s, err := newHardwareSigner(hw, nil)
	if err != nil {
		t.Fatalf("newHardwareSigner(RSA): %v", err)
	}
	msg := []byte("cac signs attestations")
	sig, err := s.Sign(bytes.NewReader(msg))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if _, ok := hw.opts.(*rsa.PSSOptions); !ok {
		t.Fatalf("card got opts %T, want *rsa.PSSOptions", hw.opts)
	}
	if err := cryptoutil.NewRSAVerifier(&priv.PublicKey, crypto.SHA256).Verify(bytes.NewReader(msg), sig); err != nil {
		t.Fatalf("default RSA verifier rejected the signature: %v", err)
	}
	v, err := s.Verifier()
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(bytes.NewReader(msg), sig); err != nil {
		t.Fatalf("signer's own verifier: %v", err)
	}
}
