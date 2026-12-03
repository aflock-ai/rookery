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

// fakeCard is an opened card handle. gen counts the opens of its reader, so a
// reopened card is told apart from the one the selection probed.
type fakeCard struct {
	reader string
	gen    int
	closed bool
}

func (c *fakeCard) Close() error { c.closed = true; return nil }

// fakeReaders opens a fresh handle on every call, as PC/SC does: a second open
// of a reader may be a different card, as far as the caller can know.
type fakeReaders struct {
	withPIV map[string]bool
	failing map[string]error
	opens   map[string]int
	handles []*fakeCard
}

var errNoCard = errors.New("no card")

func isNoCard(err error) bool { return errors.Is(err, errNoCard) }

func (f *fakeReaders) open(r string) (*fakeCard, error) {
	if err := f.failing[r]; err != nil {
		return nil, err
	}
	if !f.withPIV[r] {
		return nil, errNoCard
	}
	if f.opens == nil {
		f.opens = map[string]int{}
	}
	f.opens[r]++
	c := &fakeCard{reader: r, gen: f.opens[r]}
	f.handles = append(f.handles, c)
	return c, nil
}

func readerSet(rs ...string) map[string]bool {
	m := map[string]bool{}
	for _, r := range rs {
		m[r] = true
	}
	return m
}

func TestSelectReader(t *testing.T) {
	for _, tc := range []struct {
		name    string
		readers []string
		fake    *fakeReaders
		want    string
		wantErr string
	}{
		{name: "cac in a generic reader", readers: []string{"Identiv uTrust 3700 F"}, fake: &fakeReaders{withPIV: readerSet("Identiv uTrust 3700 F")}, want: "Identiv uTrust 3700 F"},
		{name: "card present wins over an empty yubikey-named reader", readers: []string{"Yubico YubiKey OTP+FIDO", "HID OMNIKEY 3121"}, fake: &fakeReaders{withPIV: readerSet("HID OMNIKEY 3121")}, want: "HID OMNIKEY 3121"},
		{name: "two PIV cards is ambiguous, never a guess", readers: []string{"Yubico YubiKey CCID", "HID OMNIKEY 3121"}, fake: &fakeReaders{withPIV: readerSet("Yubico YubiKey CCID", "HID OMNIKEY 3121")}, wantErr: "more than one"},
		{name: "ambiguity stops the probe before a busy third reader", readers: []string{"Yubico YubiKey CCID", "HID OMNIKEY 3121", "Busy Reader"}, fake: &fakeReaders{withPIV: readerSet("Yubico YubiKey CCID", "HID OMNIKEY 3121"), failing: map[string]error{"Busy Reader": errors.New("sharing violation")}}, wantErr: "more than one"},
		{name: "readers but no PIV card", readers: []string{"HID OMNIKEY 3121"}, fake: &fakeReaders{}, wantErr: "no PIV card"},
		{name: "a reader that could not be probed is never skipped", readers: []string{"Yubico YubiKey CCID", "HID OMNIKEY 3121"}, fake: &fakeReaders{withPIV: readerSet("Yubico YubiKey CCID"), failing: map[string]error{"HID OMNIKEY 3121": errors.New("sharing violation")}}, wantErr: "could not probe"},
		{name: "no readers", fake: &fakeReaders{}, wantErr: "no smart card readers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectReader(tc.readers, tc.fake.open, isNoCard)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
				}
				for _, h := range tc.fake.handles {
					if !h.closed {
						t.Fatalf("refused selection left the card in %q open", h.reader)
					}
				}
				return
			}
			if err != nil || got == nil || got.reader != tc.want {
				t.Fatalf("selectReader = (%+v, %v), want %q", got, err, tc.want)
			}
		})
	}
}

// The card that signs is the card the selection probed. Reopening the chosen
// reader by name would sign with whatever card sits in it by then, so the
// selection returns the probed handle itself and opens nothing again.
func TestSelectReader_ReturnsTheProbedHandleNotAReopen(t *testing.T) {
	f := &fakeReaders{withPIV: readerSet("HID OMNIKEY 3121")}
	got, err := selectReader([]string{"Yubico YubiKey OTP+FIDO", "HID OMNIKEY 3121"}, f.open, isNoCard)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.handles) != 1 || got != f.handles[0] || got.gen != 1 {
		t.Fatalf("got handle %+v, want the single probed handle (%d opened)", got, len(f.handles))
	}
	if got.closed {
		t.Fatal("selection closed the handle it returned")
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
