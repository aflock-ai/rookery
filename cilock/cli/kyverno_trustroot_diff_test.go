// jade:ring local

//go:build sigstore_verify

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
	"crypto/x509"
	"encoding/json"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/stretchr/testify/require"
)

// sigstoreGoTrustedRoot is the pre-change renderer, verbatim, kept as the
// oracle: root.NewTrustedRoot + MarshalJSON, indented.
func sigstoreGoTrustedRoot(t *testing.T, fRoot *x509.Certificate, fInters []*x509.Certificate, tRoot, tLeaf *x509.Certificate, tInters []*x509.Certificate) []byte {
	t.Helper()
	fca := &root.FulcioCertificateAuthority{Root: fRoot, Intermediates: fInters, ValidityPeriodStart: fRoot.NotBefore}
	ta := &root.SigstoreTimestampingAuthority{Root: tRoot, Intermediates: tInters, Leaf: tLeaf, ValidityPeriodStart: tRoot.NotBefore}
	tr, err := root.NewTrustedRoot(root.TrustedRootMediaType01, []root.CertificateAuthority{fca}, nil, []root.TimestampingAuthority{ta}, nil)
	require.NoError(t, err)
	b, err := tr.MarshalJSON()
	require.NoError(t, err)
	var out bytes.Buffer
	require.NoError(t, json.Indent(&out, b, "", "  "))
	return out.Bytes()
}

func TestKeylessTrustedRootMatchesSigstoreGo(t *testing.T) {
	for i := 0; i < 20; i++ {
		p := newPlatformPKI(t)
		// shape 1: production (TSA under the Fulcio root)
		got, err := keylessTrustedRoot([]*x509.Certificate{p.fulcioInter.cert, p.fulcioRoot.cert}, []*x509.Certificate{p.tsaLeaf.cert, p.tsaRoot.cert})
		require.NoError(t, err)
		want := sigstoreGoTrustedRoot(t, p.fulcioRoot.cert, []*x509.Certificate{p.fulcioInter.cert}, p.tsaRoot.cert, p.tsaLeaf.cert, nil)
		require.Equal(t, string(want), string(got))
		// shape 2: root only for Fulcio, TSA leaf under an intermediate under the root
		ti := kpIssue(t, kpCATemplate(9, "TSA Intermediate"), p.fulcioRoot)
		tl := kpIssue(t, &x509.Certificate{SerialNumber: p.tsaLeaf.cert.SerialNumber, Subject: p.tsaLeaf.cert.Subject,
			NotBefore: p.tsaLeaf.cert.NotBefore, NotAfter: p.tsaLeaf.cert.NotAfter, KeyUsage: p.tsaLeaf.cert.KeyUsage,
			ExtKeyUsage: p.tsaLeaf.cert.ExtKeyUsage}, ti)
		got, err = keylessTrustedRoot([]*x509.Certificate{p.fulcioRoot.cert}, []*x509.Certificate{tl.cert, ti.cert, p.fulcioRoot.cert})
		require.NoError(t, err)
		want = sigstoreGoTrustedRoot(t, p.fulcioRoot.cert, nil, p.fulcioRoot.cert, tl.cert, []*x509.Certificate{ti.cert})
		require.Equal(t, string(want), string(got))
	}
}
