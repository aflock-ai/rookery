// jade:ring local

package policy

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

// The issuers pin names the CA key that signed the leaf (SPKI SHA-256,
// docs/design/planned/cilock-piv-pki-roots.md §4.4): an issuing CA under the
// named root that an envelope carries, but the policy did not name, does not
// satisfy it.
func TestPKIIssuerPin(t *testing.T) {
	f := newPKIFixture(t)
	carried := pkiCA(t, "PKI ID CA-71", &f.root)
	spki := func(c pkiCert) string {
		sum := sha256.Sum256(c.cert.RawSubjectPublicKeyInfo)
		return hex.EncodeToString(sum[:])
	}
	fromInter := dodLeaf(t, f.inter, "DOE.JANE.Q.1234567890")
	cases := []struct {
		name    string
		leaf    pkiCert
		issuers []string
		accept  bool
	}{
		{"leaf from the pinned CA", fromInter, []string{spki(f.inter)}, true},
		{"one of several pins", fromInter, []string{spki(carried), spki(f.inter)}, true},
		{"leaf from a carried CA under the same root", dodLeaf(t, carried, "DOE.JANE.Q.1234567890"), []string{spki(f.inter)}, false},
		{"the root's key is not the issuer of a CA-issued leaf", fromInter, []string{spki(f.root)}, false},
		{"leaf issued by the root itself", dodLeaf(t, f.root, "DOE.JANE.Q.1234567890"), []string{spki(f.root)}, true},
		{"star is not a pin", fromInter, []string{"*"}, false},
		{"upper-case hex is malformed", fromInter, []string{strings.ToUpper(spki(f.inter))}, false},
		{"a malformed entry refuses even beside a match", fromInter, []string{spki(f.inter), "abc"}, false},
		{"no pin is no constraint", fromInter, nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, err := cryptoutil.NewX509Verifier(c.leaf.cert, []*x509.Certificate{carried.cert, f.inter.cert},
				[]*x509.Certificate{f.root.cert, f.other.cert}, time.Now(),
				cryptoutil.WithLeafExtKeyUsages(f.root.cert, f.bundles["pki"].LeafExtKeyUsages...))
			require.NoError(t, err)
			cc := CertConstraint{CommonName: "*", DNSNames: []string{"*"}, Emails: []string{"*"}, Organizations: []string{"*"},
				URIs: []string{"*"}, Roots: []string{"pki"}, Issuers: c.issuers}
			err = cc.Check(v, f.bundles)
			if c.accept {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}
