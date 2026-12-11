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

package nodeevidence

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/invopop/jsonschema"
)

// compute-start/v1 is the platform's signed record that a workspace's owner started it with a passkey, binding the
// node the platform launches for that start to that person (docs/design/planned/pushgate-compute/start-attestation.md,
// SA-D3). The owner's passkey signed a WebAuthn challenge equal to the subject digest, the SHA-256 of the start body
// in RFC 8785 form (SA-D1), so the assertion it carries is the person's signature over the start, checkable offline
// with VerifyAssertion. That the public key is this person's is the platform's statement, made under its signature.
const (
	// ComputeStartPredicateType names the predicate. A change to ComputeStart's shape bumps the version here and in
	// ComputeStartSchema in the same diff.
	ComputeStartPredicateType = "https://pushgate.dev/attestations/compute-start/v1"
	// SubjectComputeStart's sha256 digest is StartDigest of the start body.
	SubjectComputeStart = "compute-start"
)

// assuranceAAL2 is the assurance level a start, a builder grant and a Mac node approval are made at.
const assuranceAAL2 = "aal2"

// COSE algorithm identifiers a passkey signs with (RFC 9053, RFC 8812).
const (
	COSEAlgES256 = -7
	COSEAlgEdDSA = -8
	COSEAlgRS256 = -257
)

// ComputeStartBody is what the person approved: every member a string, so its RFC 8785 form needs no number rules.
type ComputeStartBody struct {
	TenantID     string `json:"tenant_id" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	WorkspaceID  string `json:"workspace_id" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	StartID      string `json:"start_id" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	OwnerUserID  string `json:"owner_user_id" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	MembershipID string `json:"membership_id" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	AWSAccountID string `json:"aws_account_id" jsonschema:"pattern=^[0-9]{12}$"`
	Region       string `json:"region" jsonschema:"pattern=^[a-z]{2}(-[a-z]+)+-[0-9]$"`
	// LaunchTemplateID, LaunchTemplateVersion and ImageID are the launch the start pins (SA-D4).
	LaunchTemplateID      string `json:"launch_template_id" jsonschema:"pattern=^lt-[0-9a-f]{17}$"`
	LaunchTemplateVersion string `json:"launch_template_version" jsonschema:"pattern=^[1-9][0-9]*$,maxLength=9"`
	ImageID               string `json:"image_id" jsonschema:"pattern=^ami-[0-9a-f]{17}$"`
	// EnrollBy is RFC 3339 UTC: after it the start enrolls nothing (SA-D6).
	EnrollBy string `json:"enroll_by"`
	// Nonce is 32 random bytes, base64url without padding, so two starts never share a challenge.
	Nonce string `json:"nonce" jsonschema:"pattern=^[A-Za-z0-9_-]{43}$"`
}

// WebAuthnAssertion is the passkey's answer to the start's challenge, every binary member base64url without
// padding, and the key that verifies it as a DER SubjectPublicKeyInfo.
type WebAuthnAssertion struct {
	RPID              string `json:"rp_id"`
	Origin            string `json:"origin"`
	CredentialID      string `json:"credential_id"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
	PublicKeySPKI     string `json:"public_key_spki"`
	Algorithm         int    `json:"alg" jsonschema:"enum=-7,enum=-8,enum=-257"`
}

// ComputeStart is the predicate.
type ComputeStart struct {
	Start ComputeStartBody `json:"start"`
	// AAL and StepUpAt are the step-up the platform recorded for the start.
	AAL       string            `json:"aal" jsonschema:"enum=aal2"`
	StepUpAt  time.Time         `json:"step_up_at"`
	Assertion WebAuthnAssertion `json:"assertion"`
}

// ComputeStartSchema is the JSON Schema of the predicate.
func ComputeStartSchema() *jsonschema.Schema { return jsonschema.Reflect(&ComputeStart{}) }

var (
	csAccountRE  = regexp.MustCompile(`^[0-9]{12}$`)
	csRegionRE   = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	csTemplateRE = regexp.MustCompile(`^lt-[0-9a-f]{17}$`)
	csVersionRE  = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)
	csImageRE    = regexp.MustCompile(`^ami-[0-9a-f]{17}$`)
	csNonceRE    = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	csRPIDRE     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
)

var b64url = base64.RawURLEncoding

func (b ComputeStartBody) validate() error {
	for _, id := range []string{b.TenantID, b.WorkspaceID, b.StartID, b.OwnerUserID, b.MembershipID} {
		if !validNodeIDPart(id) {
			return errors.New("compute-start: tenant, workspace, start, owner and membership ids must be lowercase, non-nil UUIDs")
		}
	}
	switch {
	case !csAccountRE.MatchString(b.AWSAccountID) || !csRegionRE.MatchString(b.Region):
		return errors.New("compute-start: aws_account_id or region is malformed")
	case !csTemplateRE.MatchString(b.LaunchTemplateID) || !csVersionRE.MatchString(b.LaunchTemplateVersion) || !csImageRE.MatchString(b.ImageID):
		return errors.New("compute-start: launch template id, version or image id is malformed")
	case !csNonceRE.MatchString(b.Nonce):
		return errors.New("compute-start: nonce is not 32 bytes of base64url")
	}
	t, err := time.Parse(time.RFC3339, b.EnrollBy)
	if err != nil || t.Location() != time.UTC || !strings.HasSuffix(b.EnrollBy, "Z") || t.Format(time.RFC3339) != b.EnrollBy {
		return errors.New("compute-start: enroll_by is not an RFC 3339 UTC time in seconds")
	}
	return nil
}

// StartDigest is the SHA-256 of the body's RFC 8785 form: the statement's subject digest and the WebAuthn
// challenge the owner's passkey signs (SA-D1).
func StartDigest(b ComputeStartBody) ([]byte, error) {
	if err := b.validate(); err != nil {
		return nil, err
	}
	var m map[string]any
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	hexDigest, err := jcsDigest(m)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(hexDigest)
}

func (p ComputeStart) validate() error {
	if err := p.Start.validate(); err != nil {
		return err
	}
	if p.AAL != assuranceAAL2 {
		return errors.New("compute-start: a start activates a node only at aal2")
	}
	if p.StepUpAt.IsZero() || p.StepUpAt.Location() != time.UTC {
		return errors.New("compute-start: step_up_at is not a UTC time")
	}
	return p.Assertion.validate()
}

func (a WebAuthnAssertion) validate() error {
	if !csRPIDRE.MatchString(a.RPID) {
		return errors.New("compute-start: rp_id is not a lowercase host name")
	}
	if err := originFor(a.Origin, a.RPID); err != nil {
		return err
	}
	for name, v := range map[string]string{"credential_id": a.CredentialID, "authenticator_data": a.AuthenticatorData,
		"client_data_json": a.ClientDataJSON, "signature": a.Signature, "public_key_spki": a.PublicKeySPKI} {
		if b, err := b64url.DecodeString(v); err != nil || len(b) == 0 || b64url.EncodeToString(b) != v {
			return fmt.Errorf("compute-start: assertion.%s is not canonical base64url", name)
		}
	}
	switch a.Algorithm {
	case COSEAlgES256, COSEAlgEdDSA, COSEAlgRS256:
		return nil
	}
	return fmt.Errorf("compute-start: assertion alg %d is not ES256, EdDSA or RS256", a.Algorithm)
}

// originFor: an https origin, no path, port or credentials, whose host is the RP id or a subdomain of it (the
// WebAuthn RP id rule).
func originFor(origin, rpID string) error {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Port() != "" || u.User != nil || u.Path != "" || u.RawQuery != "" ||
		u.Fragment != "" || u.Host != strings.ToLower(u.Host) || (u.Host != rpID && !strings.HasSuffix(u.Host, "."+rpID)) {
		return errors.New("compute-start: origin is not an https origin of the rp_id")
	}
	return nil
}

// NewComputeStartStatement builds the in-toto statement the platform signs. The predicate is checked first, and so is
// the assertion: the platform never signs a start whose passkey signature does not verify.
func NewComputeStartStatement(p ComputeStart) ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	if err := p.VerifyAssertion(); err != nil {
		return nil, err
	}
	digest, err := StartDigest(p.Start)
	if err != nil {
		return nil, err
	}
	pred, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	dv, err := cryptoutil.DigestValueFromString("sha256")
	if err != nil {
		return nil, fmt.Errorf("compute-start: %w", err)
	}
	st, err := intoto.NewStatementV1(ComputeStartPredicateType, pred, map[string]cryptoutil.DigestSet{
		SubjectComputeStart: {dv: hex.EncodeToString(digest)},
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(st)
}

// ParseComputeStartStatement reads a statement exactly: the v1 statement type, this predicate type, one
// compute-start subject whose sha256 digest is the start body's, every member by its exact name, and the passkey's
// signature verified. Anything else is refused, never read around. The envelope's platform signature is the
// caller's to verify, as for every platform statement.
func ParseComputeStartStatement(payload []byte) (ComputeStart, error) {
	var none ComputeStart
	subject, raw, err := computeStartEnvelope(payload)
	if err != nil {
		return none, err
	}
	p, err := decodeComputeStart(raw)
	if err != nil {
		return none, err
	}
	digest, err := StartDigest(p.Start)
	if err != nil {
		return none, err
	}
	if hex.EncodeToString(digest) != subject {
		return none, errors.New("compute-start: the subject digest is not the start body's")
	}
	if err := p.VerifyAssertion(); err != nil {
		return none, err
	}
	return p, nil
}

// computeStartEnvelope checks the statement around the predicate: the v1 statement type, this predicate type, and
// exactly one compute-start subject with one lowercase sha256 digest, which it returns with the raw predicate.
func computeStartEnvelope(payload []byte) (string, json.RawMessage, error) {
	if err := requireAll(payload, reflect.TypeOf(intoto.Statement{}), "statement"); err != nil {
		return "", nil, err
	}
	var st intoto.Statement
	d := json.NewDecoder(bytes.NewReader(payload))
	d.DisallowUnknownFields()
	if err := d.Decode(&st); err != nil {
		return "", nil, err
	}
	if st.Type != intoto.StatementTypeV1 || st.PredicateType != ComputeStartPredicateType {
		return "", nil, errors.New("compute-start: not a v1 compute-start/v1 statement")
	}
	if len(st.Subject) != 1 || st.Subject[0].Name != SubjectComputeStart {
		return "", nil, errors.New("compute-start: the statement needs exactly one compute-start subject")
	}
	v, ok := st.Subject[0].Digest["sha256"]
	if len(st.Subject[0].Digest) != 1 || !ok || !isHex64(v) {
		return "", nil, errors.New("compute-start: the subject needs exactly one lowercase sha256 digest")
	}
	return v, st.Predicate, nil
}

// decodeComputeStart decodes the predicate with every member present once by its exact name, step_up_at written in
// UTC, and the builder's checks.
func decodeComputeStart(raw json.RawMessage) (ComputeStart, error) {
	var p ComputeStart
	if err := requireAll(raw, reflect.TypeOf(ComputeStart{}), "predicate"); err != nil {
		return p, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, err
	}
	if !bytes.HasSuffix(bytes.TrimSpace(mustMember(raw, "step_up_at")), []byte(`Z"`)) {
		return p, errors.New("compute-start: step_up_at is not written in UTC")
	}
	p.StepUpAt = p.StepUpAt.UTC()
	return p, p.validate()
}

// mustMember is one member's raw value, or nil.
func mustMember(raw json.RawMessage, name string) json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m[name]
}

// WebAuthn authenticator data flags (WebAuthn Level 3, 6.1).
const (
	authFlagUP  = 0x01
	authFlagUV  = 0x04
	authDataMin = 37
)

// VerifyAssertion checks the owner's passkey signed this start: clientDataJSON is a webauthn.get for this start's
// challenge from the assertion's origin, the authenticator data names the RP id with user presence and verification,
// and the signature over authenticator data and the hash of clientDataJSON verifies under the public key with its
// declared algorithm. It reads nothing but the predicate, so it runs offline.
func (p ComputeStart) VerifyAssertion() error {
	// Every check the parser makes, so a caller that never parsed a statement gets them too: canonical base64url
	// above all, which the decoder below would otherwise read around (it skips newlines).
	if err := p.validate(); err != nil {
		return err
	}
	a := p.Assertion
	digest, err := StartDigest(p.Start)
	if err != nil {
		return err
	}
	cdj, _ := b64url.DecodeString(a.ClientDataJSON)
	if err := checkClientData(cdj, digest, a.Origin); err != nil {
		return err
	}
	ad, _ := b64url.DecodeString(a.AuthenticatorData)
	if err := checkAuthenticatorData(ad, a.RPID); err != nil {
		return err
	}
	der, _ := b64url.DecodeString(a.PublicKeySPKI)
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return fmt.Errorf("compute-start: public_key_spki: %w", err)
	}
	sig, _ := b64url.DecodeString(a.Signature)
	cdHash := sha256.Sum256(cdj)
	signed := append(append([]byte{}, ad...), cdHash[:]...)
	if !verifyCOSE(a.Algorithm, pub, signed, sig) {
		return errors.New("compute-start: the passkey signature does not verify under its public key")
	}
	return nil
}

// checkClientData: a webauthn.get for exactly this challenge, from origin, not made cross-origin.
func checkClientData(cdj, challenge []byte, origin string) error {
	var cd struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin *bool  `json:"crossOrigin"`
		TopOrigin   string `json:"topOrigin"`
	}
	if err := json.Unmarshal(cdj, &cd); err != nil {
		return errors.New("compute-start: clientDataJSON is not JSON")
	}
	switch {
	case cd.Type != "webauthn.get":
		return errors.New("compute-start: clientDataJSON is not an assertion (webauthn.get)")
	case cd.Challenge != b64url.EncodeToString(challenge):
		return errors.New("compute-start: the passkey signed another challenge than this start's")
	case cd.Origin != origin:
		return errors.New("compute-start: clientDataJSON's origin is not the assertion's")
	case (cd.CrossOrigin != nil && *cd.CrossOrigin) || cd.TopOrigin != "":
		return errors.New("compute-start: the assertion was made cross-origin")
	}
	return nil
}

// checkAuthenticatorData: long enough, for this RP id, with user presence and user verification.
func checkAuthenticatorData(ad []byte, rpID string) error {
	rpHash := sha256.Sum256([]byte(rpID))
	switch {
	case len(ad) < authDataMin:
		return errors.New("compute-start: authenticator data is short")
	case !bytes.Equal(ad[:32], rpHash[:]):
		return errors.New("compute-start: authenticator data names another RP id")
	case ad[32]&authFlagUP == 0 || ad[32]&authFlagUV == 0:
		return errors.New("compute-start: the passkey did not verify the user (UP and UV are required)")
	}
	return nil
}

// verifyCOSE verifies sig over msg with pub under the registry algorithm whose COSE id is alg, and no other
// (cryptoutil.NewVerifierForAlgorithm: the key must fit that id, so a P-384 key declared ES256 is refused, and the
// RSA modulus floor applies). It names no algorithm itself (crypto-agility.md section 3.7).
func verifyCOSE(alg int, pub any, msg, sig []byte) bool {
	for _, a := range cryptoutil.Algorithms() {
		if a.COSE == 0 || a.COSE != alg || a.VerifyOnly {
			continue
		}
		v, err := cryptoutil.NewVerifierForAlgorithm(a.ID, pub)
		if err != nil {
			return false
		}
		return v.Verify(bytes.NewReader(msg), sig) == nil
	}
	return false
}
