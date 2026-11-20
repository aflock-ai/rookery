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

// Package boundaryjudge establishes the facts nodeevidence.Verify decides an
// ALPS 2 launch boundary from, and turns its result into the boundary report
// and the ALPS level. `cilock verify` and the platform's attestation page both
// call it, so a level shown on the page is the level the CLI derives from the
// same three envelopes (docs/design/planned/alps2-linux-v5.md, lane F2;
// judge#15296). Every fact it cannot establish is left zero, which fails the
// check that reads it: no evidence is never credit.
package boundaryjudge

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/gitoid"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
)

// MaxEnvelope bounds a receipt or registration read for judging.
const MaxEnvelope = 4 << 20

const gitoidPrefix = "gitoid:blob:sha256:"

// Evidence is one receipt and one registration, each read once.
type Evidence struct {
	Receipt      nodeevidence.ReceiptFacts
	Registration nodeevidence.RegistrationFacts
	// ReceiptGitoid and RegistrationGitoid are gitoid:blob:sha256:<hex> of
	// the bytes each was decoded from; empty when absent.
	ReceiptGitoid      string
	RegistrationGitoid string
}

// NoEvidence is the evidence for a collection whose receipt or registration
// could not be established: revocation unknown, nothing else.
func NoEvidence() Evidence {
	return Evidence{Registration: nodeevidence.RegistrationFacts{Revocation: nodeevidence.RevocationUnknown}}
}

// Signer is the platform's published registration signer identity: the one
// email SAN and the Fulcio issuer its leaf carries.
type Signer struct {
	SAN    string
	Issuer string
}

// Collection is one verified collection signature: its leaf, the TSA times
// verified over it, the gitoid of the envelope bytes that were verified ("" if
// none were hashed), and the subjects of its verified statement.
type Collection struct {
	Leaf     *x509.Certificate
	Times    []time.Time
	Gitoid   string
	Subjects []intoto.Subject
}

// Report judges the boundary for one verified collection signer at now.
func Report(c Collection, ev Evidence, now time.Time) *standards.BoundaryReport {
	spki, _ := nodeevidence.SPKIDigest(c.Leaf.PublicKey)
	in := nodeevidence.Inputs{
		Collection: nodeevidence.CollectionFacts{
			LeafSPKISHA256: spki,
			TenantID:       LeafTenant(c.Leaf),
			TimestampedAt:  Earliest(c.Times),
			LeafNotBefore:  c.Leaf.NotBefore.UTC(),
			LeafNotAfter:   c.Leaf.NotAfter.UTC(),
			LeafSPIFFEID:   leafSPIFFEID(c.Leaf),
			// Every launch-receipt subject, one entry each, so a doubled or
			// malformed one stays visible to B7e.
			LaunchReceiptSubjects: LaunchReceiptSubjects(c.Subjects),
		},
		Receipt:      ev.Receipt,
		Registration: ev.Registration,
	}
	r := nodeevidence.Verify(in, Policy(now))
	comparand := ""
	if ek := ev.Registration.Predicate.EK; ek != nil {
		comparand = ek.Comparand
	}
	rep := &standards.BoundaryReport{
		Credited:     r.Credited,
		EKTrust:      r.EKTrust,
		EKComparand:  comparand,
		Collection:   standards.BoundaryRef{Gitoid: c.Gitoid, LeafSPKISHA256: spki},
		Receipt:      standards.BoundaryRef{Gitoid: ev.ReceiptGitoid},
		Registration: standards.BoundaryRef{Gitoid: ev.RegistrationGitoid},
	}
	// A registration that never verified has no revocation state to fix:
	// the note's fix line would sit under the B2 rows naming what is missing.
	if ev.Registration.Revocation == nodeevidence.RevocationUnknown && len(ev.Registration.Unverified) == 0 {
		rep.Notes = append(rep.Notes, "revocation_unchecked_offline")
	}
	for _, fl := range r.Failed {
		rep.Failed = append(rep.Failed, standards.BoundaryFailure{Check: string(fl.Check), Reason: fl.Reason})
	}
	return rep
}

// Policy is the verifier policy every caller judges with.
func Policy(now time.Time) nodeevidence.Policy {
	return nodeevidence.Policy{
		PublishedTemplates:        nodeevidence.PublishedUnitTemplates(),
		PublishedPlistTemplates:   nodeevidence.PublishedPlistTemplates(),
		PublishedSeatbeltProfiles: nodeevidence.PublishedSeatbeltProfiles(),
		AcceptedEKTrust:           []string{nodeevidence.EKTrustManufacturerChain, nodeevidence.EKTrustTenantAllowlist, nodeevidence.EKTrustAWSEC2Verified},
		AllowedDropinKeys:         nodeevidence.DefaultAllowedDropinKeys,
		Now:                       now,
	}
}

// Observe sets the ALPS facts of one verified x509 collection signer on o:
// signed, timestamped when a TSA time covers that signature, its principal,
// whether that leaf itself chains to the platform anchor, and its boundary
// report (nil when none was judged). A leaf counts as platform issued only
// when it chains to anchor; nil anchor means nothing does.
func Observe(o *standards.Observations, x *cryptoutil.X509Verifier, times []time.Time, anchor []*x509.Certificate, rep *standards.BoundaryReport) {
	o.Signed = true
	o.Timestamped = len(times) > 0
	o.Principal = standards.LeafFromCertificate(x.Certificate()).Principal
	o.ChainsToPlatformAnchor = ChainsToAnchor(x, anchor)
	o.Boundary = rep
	o.BoundaryByObserver = rep != nil && rep.Credited
}

// ChainsToAnchor reports whether the verified leaf chains to one of the
// anchor roots, through the intermediates it was verified with, at the
// verifier's trusted time and for code signing.
func ChainsToAnchor(x *cryptoutil.X509Verifier, anchor []*x509.Certificate) bool {
	for _, root := range anchor {
		if root != nil && x.BelongsToRoot(root) == nil {
			return true
		}
	}
	return false
}

// DecodeWithGitoid decodes an envelope from raw and names those exact bytes.
func DecodeWithGitoid(raw []byte) (dsse.Envelope, string, error) {
	gid, err := gitoid.New(bytes.NewReader(raw), gitoid.WithSha256(), gitoid.WithContentLength(int64(len(raw))))
	if err != nil {
		return dsse.Envelope{}, "", err
	}
	var env dsse.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return dsse.Envelope{}, "", fmt.Errorf("decode envelope: %w", err)
	}
	return env, gid.URI(), nil
}

// Receipt is the evidence for the receipt a collection names by want (bare
// hex), read from raw. Bytes that do not hash to want are not evidence of
// anything and give NoEvidence. nodeKey is the receipt's node-key subject,
// read from the not-yet-verified payload only to find its registration;
// Verify then checks the receipt under that registration's key.
func Receipt(ctx context.Context, want string, raw []byte, tsv []timestamp.TimestampVerifier) (ev Evidence, nodeKey string) {
	ev = NoEvidence()
	if !IsHex64(want) || len(raw) > MaxEnvelope {
		return ev, ""
	}
	env, gid, err := DecodeWithGitoid(raw)
	if err != nil || gid != gitoidPrefix+want {
		return ev, ""
	}
	ev.Receipt = nodeevidence.ReceiptFacts{Envelope: env, TimestampedAt: SignatureTime(ctx, env, tsv), Gitoid: want}
	ev.ReceiptGitoid = gid
	nodeKey = StatementSubject(env.Payload, nodeevidence.SubjectNodeKey)
	if !IsHex64(nodeKey) {
		return ev, ""
	}
	return ev, nodeKey
}

// LiveRegistration sets the registration the platform served as live for the
// receipt's node key: verified under the anchor and the published signer, and
// active because the platform served it. raw that does not decode leaves the
// registration unknown.
func LiveRegistration(ev *Evidence, raw []byte, anchor []*x509.Certificate, signer Signer, tsv []timestamp.TimestampVerifier) {
	if len(raw) > MaxEnvelope {
		return
	}
	env, gid, err := DecodeWithGitoid(raw)
	if err != nil {
		return
	}
	ev.Registration = RegistrationFacts(env, anchor, signer, tsv)
	ev.Registration.Revocation = nodeevidence.RevocationActive
	ev.RegistrationGitoid = gid
}

// SignatureTime is the earliest TSA time over the envelope's one signature;
// zero when it has more or fewer than one, or no token verifies. The token is
// bound to the signature bytes; B1 binds those bytes to the node key.
func SignatureTime(ctx context.Context, env dsse.Envelope, tsv []timestamp.TimestampVerifier) time.Time {
	if len(env.Signatures) != 1 {
		return time.Time{}
	}
	sig := env.Signatures[0]
	var times []time.Time
	for _, ts := range sig.Timestamps {
		for _, v := range tsv {
			if t, err := v.Verify(ctx, bytes.NewReader(ts.Data), bytes.NewReader(sig.Signature)); err == nil {
				times = append(times, t)
			}
		}
	}
	return Earliest(times)
}

// RegistrationFacts verifies the registration under the platform anchor and
// requires the platform signer identity published with it: every agent leaf
// also chains to that anchor, so the anchor alone would let an agent register
// its own node (plan B2, red team H1). No published identity, no credit.
// Revocation is left unknown; only the caller that read the registration
// live may set it.
func RegistrationFacts(env dsse.Envelope, anchor []*x509.Certificate, signer Signer, tsv []timestamp.TimestampVerifier) nodeevidence.RegistrationFacts {
	f := nodeevidence.RegistrationFacts{Revocation: nodeevidence.RevocationUnknown}
	if len(anchor) == 0 {
		return f
	}
	checked, err := env.Verify(dsse.VerifyWithRoots(anchor...), dsse.VerifyWithTimestampVerifiers(tsv...))
	if err == nil {
		for _, c := range checked {
			if x, ok := c.Verifier.(*cryptoutil.X509Verifier); ok && c.Error == nil && IsPlatformSigner(x.Certificate(), signer) {
				f.SignerChainsToAnchor = true
				f.TimestampedAt = Earliest(c.VerifiedTimestamps)
			}
		}
	}
	if !f.SignerChainsToAnchor {
		f.Unverified = unverifiedReasons(env, anchor, signer, tsv, err)
		return f
	}
	var st intoto.Statement
	if env.PayloadType != intoto.PayloadType || json.Unmarshal(env.Payload, &st) != nil || st.PredicateType != nodeevidence.RegistrationPredicateType {
		return f
	}
	subj := map[string]string{}
	for _, s := range st.Subject {
		if _, dup := subj[s.Name]; dup {
			return f
		}
		subj[s.Name] = s.Digest["sha256"]
	}
	if json.Unmarshal(st.Predicate, &f.Predicate) == nil {
		f.Subjects = subj
	}
	return f
}

// unverifiedReasons names why env did not verify under anchor as the platform
// signer, one reason per input, so a refusal says what to pass instead of
// blaming the anchor (judge#15295): the anchor pin supplies neither the signer
// identity nor timestamp trust, and a short-lived Fulcio leaf verifies only at
// a trusted signing time. Diagnostic only: it reads the unverified leaf to
// tell those apart and never credits anything; verifyErr is env.Verify's.
func unverifiedReasons(env dsse.Envelope, anchor []*x509.Certificate, signer Signer, tsv []timestamp.TimestampVerifier, verifyErr error) []string {
	var why []string
	if signer.SAN == "" || signer.Issuer == "" {
		why = append(why, "no platform signer identity is pinned to check the node registration's signer against: "+
			"pass --platform-signer-san and --platform-signer-issuer, or verify from a `cilock login` session")
	}
	leaf, inters, err := signatureChain(env)
	if err != nil {
		return append(why, fmt.Sprintf("the node registration does not verify under the pinned platform anchor: %v", err))
	}
	chainErr := chainsAtIssuance(leaf, inters, anchor)
	switch {
	case chainErr != nil:
		why = append(why, fmt.Sprintf("the node registration's signer certificate does not chain to the pinned platform anchor: %v", chainErr))
	case len(tsv) == 0:
		why = append(why, "no timestamp authority is trusted, so the node registration's short-lived signer certificate "+
			"cannot be checked at its signing time: pass --policy-timestamp-servers, or verify from a `cilock login` session")
	case !anyTimestampVerifies(env.Signatures[0], tsv):
		why = append(why, "none of the node registration's timestamps verifies under the trusted timestamp authorities (--policy-timestamp-servers)")
	case verifyErr != nil:
		why = append(why, fmt.Sprintf("the node registration does not verify under the pinned platform anchor: %v", verifyErr))
	case len(why) == 0 && !IsPlatformSigner(leaf, signer):
		why = append(why, fmt.Sprintf("the node registration is signed under the pinned platform anchor, but not by the pinned platform signer (san %q, issuer %q)",
			signer.SAN, signer.Issuer))
	}
	if len(why) == 0 {
		why = append(why, "the node registration is not signed by the pinned platform anchor")
	}
	return why
}

// signatureChain is the leaf and intermediates of env's one signature.
func signatureChain(env dsse.Envelope) (*x509.Certificate, []*x509.Certificate, error) {
	if len(env.Signatures) != 1 {
		return nil, nil, fmt.Errorf("it carries %d signatures, want one", len(env.Signatures))
	}
	sig := env.Signatures[0]
	leaf, err := cryptoutil.TryParseCertificate(sig.Certificate)
	if err != nil {
		return nil, nil, fmt.Errorf("its signer certificate: %w", err)
	}
	var inters []*x509.Certificate
	for _, raw := range sig.Intermediates {
		if c, err := cryptoutil.TryParseCertificate(raw); err == nil {
			inters = append(inters, c)
		}
	}
	return leaf, inters, nil
}

// chainsAtIssuance checks leaf against anchor for code signing at the leaf's
// own NotBefore, a time it was valid at, so an expired short-lived leaf is told
// apart from one that never chained.
func chainsAtIssuance(leaf *x509.Certificate, inters, anchor []*x509.Certificate) error {
	roots, pool := x509.NewCertPool(), x509.NewCertPool()
	for _, c := range anchor {
		if c != nil {
			roots.AddCert(c)
		}
	}
	for _, c := range inters {
		pool.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, CurrentTime: leaf.NotBefore,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}})
	return err
}

// anyTimestampVerifies reports whether any of sig's timestamps verifies over
// its signature under one of tsv.
func anyTimestampVerifies(sig dsse.Signature, tsv []timestamp.TimestampVerifier) bool {
	for _, ts := range sig.Timestamps {
		for _, v := range tsv {
			if _, err := v.Verify(context.Background(), bytes.NewReader(ts.Data), bytes.NewReader(sig.Signature)); err == nil {
				return true
			}
		}
	}
	return false
}

// IsPlatformSigner reports whether c is the published platform signer: no URI
// or DNS SAN, exactly the one email SAN, and the published Fulcio issuer.
func IsPlatformSigner(c *x509.Certificate, want Signer) bool {
	return c != nil && want.SAN != "" && want.Issuer != "" && len(c.URIs) == 0 && len(c.DNSNames) == 0 &&
		len(c.EmailAddresses) == 1 && c.EmailAddresses[0] == want.SAN &&
		standards.LeafFromCertificate(c).Issuer == want.Issuer
}

// LaunchReceiptSubjects is the gitoid:sha256 value of every subject named
// launch-receipt.
func LaunchReceiptSubjects(subjects []intoto.Subject) []string {
	var out []string
	for _, s := range subjects {
		if s.Name == nodeevidence.SubjectLaunchReceipt {
			out = append(out, s.Digest[nodeevidence.LaunchReceiptDigest])
		}
	}
	return out
}

// StatementSubject is the sha256 digest of the one subject named name in an
// in-toto statement payload; "" if absent or named twice.
func StatementSubject(payload []byte, name string) string {
	var st intoto.Statement
	if json.Unmarshal(payload, &st) != nil {
		return ""
	}
	found := ""
	for _, s := range st.Subject {
		if s.Name != name {
			continue
		}
		if found != "" {
			return ""
		}
		found = s.Digest["sha256"]
	}
	return found
}

var tenantLeafURI = regexp.MustCompile(`^spiffe://[^/]+/tenant/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/agent/[^/]+$`)

// LeafTenant is the tenant the leaf's one SPIFFE URI names; "" otherwise.
func LeafTenant(c *x509.Certificate) string {
	if len(c.URIs) != 1 {
		return ""
	}
	m := tenantLeafURI.FindStringSubmatch(c.URIs[0].String())
	if m == nil {
		return ""
	}
	return m[1]
}

// leafSPIFFEID is the leaf's one URI SAN; "" when it has none or several.
func leafSPIFFEID(c *x509.Certificate) string {
	if len(c.URIs) != 1 {
		return ""
	}
	return c.URIs[0].String()
}

// IsHex64 reports whether s is 64 lowercase hex digits.
func IsHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	return strings.Trim(s, "0123456789abcdef") == ""
}

// Earliest is the earliest of ts in UTC; zero when ts is empty.
func Earliest(ts []time.Time) time.Time {
	var e time.Time
	for _, t := range ts {
		if e.IsZero() || t.Before(e) {
			e = t
		}
	}
	return e.UTC()
}
