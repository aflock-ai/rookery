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
	if ev.Registration.Revocation == nodeevidence.RevocationUnknown {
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
	if err != nil {
		return f
	}
	for _, c := range checked {
		if x, ok := c.Verifier.(*cryptoutil.X509Verifier); ok && c.Error == nil && IsPlatformSigner(x.Certificate(), signer) {
			f.SignerChainsToAnchor = true
			f.TimestampedAt = Earliest(c.VerifiedTimestamps)
		}
	}
	if !f.SignerChainsToAnchor {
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
