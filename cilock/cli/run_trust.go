package cli

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/options"
)

// trustSourcesPage is the platform page where a tenant admin adds a trust
// source (judge web/src/routes.tsx, the Credentials page's trust-sources tab).
const trustSourcesPage = "/settings/api-tokens?tab=trust-sources"

// uploadTrustReport turns the platform's upload trust answer into the run
// summary's: nil when there was no answer, or one this cilock does not know
// (another version, another state), so nothing is ever read into it. For
// REJECTED it names what to add, from the envelope cilock signed.
func uploadTrustReport(t *archivista.UploadTrust, env dsse.Envelope, platformURL string) *options.UploadTrust {
	if t == nil || t.Version != archivista.UploadTrustVersion {
		return nil
	}
	switch t.State {
	case archivista.UploadTrustVerified, archivista.UploadTrustUnknown:
		return &options.UploadTrust{State: t.State}
	case archivista.UploadTrustRejected:
		r := &options.UploadTrust{State: t.State, Add: trustSourcesToAdd(env)}
		if platformURL != "" {
			r.Where = strings.TrimRight(platformURL, "/") + trustSourcesPage
		}
		return r
	}
	return nil
}

// trustSourcesToAdd names, per signature, the trust source that would admit
// it: for a certificate signature the CA at the top of the chain the envelope
// carries, by subject; for a raw-key signature its key id. Duplicates once.
func trustSourcesToAdd(env dsse.Envelope) []string {
	var out []string
	seen := map[string]bool{}
	for _, sig := range env.Signatures {
		what := ""
		if len(sig.Certificate) > 0 {
			if ca := chainTopIssuer(sig); ca != "" {
				what = "the CA " + strconv.Quote(ca)
			}
		} else if keyIDPrintable(sig.KeyID) {
			what = "the public key with key id " + sig.KeyID
		}
		if what != "" && !seen[what] {
			seen[what] = true
			out = append(out, what)
		}
	}
	return out
}

// chainTopIssuer follows the issuer chain up from the signing leaf through the
// intermediates the signature carries (in any order; an unrelated certificate
// in the bundle is never on that path) and names the CA at its top: the
// subject of a self-signed certificate it reaches, else the issuer of the last
// certificate it could follow. "" when the leaf does not parse.
//
// A step up is taken only to a certificate whose key verifies the signature
// on the one below, never by subject alone: during a CA rotation two
// intermediates can share a subject and differ in key and issuer, and bundle
// order must not decide which root the warning names (#25167). Likewise a
// self-issued certificate ends the chain only when its own signature verifies.
func chainTopIssuer(sig dsse.Signature) string {
	cur := parsePEMCert(sig.Certificate)
	if cur == nil {
		return ""
	}
	var pool []*x509.Certificate
	for _, raw := range sig.Intermediates {
		if c := parsePEMCert(raw); c != nil {
			pool = append(pool, c)
		}
	}
	for range pool {
		if selfSigned(cur) {
			break
		}
		var next *x509.Certificate
		for _, c := range pool {
			if c != cur && bytes.Equal(c.RawSubject, cur.RawIssuer) && cur.CheckSignatureFrom(c) == nil {
				next = c
				break
			}
		}
		if next == nil {
			break
		}
		cur = next
	}
	if selfSigned(cur) {
		return cur.Subject.String()
	}
	return cur.Issuer.String()
}

func parsePEMCert(raw []byte) *x509.Certificate {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return c
}

// keyIDPrintable admits a key id made of the characters key ids use, so text
// the envelope carries is never echoed raw.
func keyIDPrintable(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(":._-", r)) {
			return false
		}
	}
	return true
}
