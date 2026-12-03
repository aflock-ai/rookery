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
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

func testCertDER(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "CAC.TEST.1234567890"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// certObject builds the GET DATA response for a PIV certificate object
// (SP 800-73-4 Part 1, Appendix A): 53 { 70 cert, 71 certinfo, FE lrc }.
func certObject(cert []byte, certInfo ...byte) []byte {
	inner := marshalASN1(0x70, cert)
	if len(certInfo) > 0 {
		inner = append(inner, marshalASN1(0x71, certInfo)...)
	}
	inner = append(inner, 0xfe, 0x00)
	return marshalASN1(0x53, inner)
}

// A government PIV card may store its certificate gzip-compressed and say so in
// the CertInfo byte (0x01). The certificate parses either way; an unknown
// CertInfo value and a decompression bomb are errors, never a guess.
func TestParseCertObject(t *testing.T) {
	der := testCertDER(t)
	bomb := gz(t, make([]byte, maxCertSize+1))
	for _, tc := range []struct {
		name    string
		resp    []byte
		wantErr string
	}{
		{name: "no certinfo (yubikey)", resp: certObject(der)},
		{name: "certinfo 00 uncompressed", resp: certObject(der, 0x00)},
		{name: "certinfo 01 gzip (cac)", resp: certObject(gz(t, der), 0x01)},
		{name: "certinfo 01 but not gzip", resp: certObject(der, 0x01), wantErr: "decompressing"},
		{name: "unknown certinfo", resp: certObject(der, 0x04), wantErr: "certinfo"},
		{name: "decompression bomb", resp: certObject(bomb, 0x01), wantErr: "larger than"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, err := parseCertObject(tc.resp)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseCertObject: %v", err)
			}
			if !bytes.Equal(cert.Raw, der) {
				t.Fatal("parsed certificate differs from the one stored")
			}
		})
	}
}
