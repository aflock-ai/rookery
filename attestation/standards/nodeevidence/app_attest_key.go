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
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/invopop/jsonschema"
)

// node-app-attest-key/v1 is the platform's signed statement of what it verified of one App Attest key, once, when it
// wrote the NodeAppAttestKey row (docs/design/planned/node-app-attest-key-predicate.md, D-1). Its gitoid is the row's
// attestation_gitoid and node-registration/v4's apple.attestation_gitoid. It records what the platform verified,
// never a declaration, so it carries no approver: the approval of the node key is a separate act (D-2).
const (
	// AppAttestKeyPredicateType names the predicate. A change to AppAttestKey's shape bumps the version here and in
	// AppAttestKeySchema in the same diff.
	AppAttestKeyPredicateType = "https://pushgate.dev/attestations/node-app-attest-key/v1"
	// SubjectNodeKeySPKI's digest is sha256 of the Secure Enclave node key's SPKI DER, the subject name the
	// node-key-approval ceremony uses.
	SubjectNodeKeySPKI = "node-key-spki"
	// SubjectAppAttestKeyID's digest is AppAttestKeyIDDigest of the App Attest key id.
	SubjectAppAttestKeyID = "app-attest-key-id"
)

// AppAttestKey is the predicate. Every member is required; requested_by's source and email follow its kind.
type AppAttestKey struct {
	TenantID string `json:"tenant_id" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	// NodeID is the node's SPIFFE ID, NodeSPIFFEID of the tenant and NodeSEUUID(tenant, node key digest).
	NodeID string `json:"node_id" jsonschema:"pattern=^spiffe://[a-z0-9._-]+/tenant/[0-9a-f-]{36}/node/[0-9a-f-]{36}$"`
	// AppID is TeamID.bundleID as appattest.Verify accepted it.
	AppID       string `json:"app_id" jsonschema:"pattern=^[A-Z0-9]{10}\\.[A-Za-z0-9.-]+$"` // the Go check also bounds it at 155
	Environment string `json:"environment" jsonschema:"enum=production,enum=development"`   // jade:allow: Apple's App Attest environments, not deploy targets
	// VerifiedAt is the server clock at verification, the row's verified_at, in UTC.
	VerifiedAt time.Time `json:"verified_at"`
	// AttestationSHA256 is SHA-256 of the attestation object bytes the platform verified.
	AttestationSHA256 string                `json:"attestation_sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	RequestedBy       AppAttestKeyRequester `json:"requested_by"`
}

// AppAttestKeyRequester is who asked, fixed by the door, never by a request body: a node at the source address the
// door observed, or a signed-in person by the session's email. The shape of node-ek-approval's requested_by.
type AppAttestKeyRequester struct {
	Kind   string `json:"kind" jsonschema:"enum=node,enum=user"`
	Source string `json:"source,omitempty"`
	Email  string `json:"email,omitempty"`
}

// AppAttestKeyStatement is a parsed statement: the predicate and its two subject digests.
type AppAttestKeyStatement struct {
	NodeKeySPKISHA256    string
	AppAttestKeyIDDigest string
	Predicate            AppAttestKey
}

var (
	appIDRE      = regexp.MustCompile(`^[A-Z0-9]{10}\.[A-Za-z0-9.-]{1,155}$`)
	appAttestKID = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// AppAttestKeyIDDigest is the app-attest-key-id subject's digest: SHA-256 of the key id's 32 bytes, given as the
// lowercase hex node-registration/v4 carries in apple.app_attest_key_id.
func AppAttestKeyIDDigest(keyIDHex string) (string, error) {
	if !appAttestKID.MatchString(keyIDHex) {
		return "", errors.New("app attest key id is not 64 lowercase hex characters")
	}
	raw, _ := hex.DecodeString(keyIDHex)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// AppAttestKeySchema is the JSON Schema of the predicate.
func AppAttestKeySchema() *jsonschema.Schema { return jsonschema.Reflect(&AppAttestKey{}) }

// validate refuses a predicate the statement cannot be signed or read with, against the node key digest it is about.
func (p AppAttestKey) validate(nodeKeySPKISHA256 string) error {
	if err := p.validateNode(nodeKeySPKISHA256); err != nil {
		return err
	}
	switch {
	case !appIDRE.MatchString(p.AppID):
		return errors.New("node-app-attest-key: app_id is not TeamID.bundleID")
	case p.Environment != "production" && p.Environment != "development":
		return errors.New("node-app-attest-key: environment is neither production nor development")
	case p.VerifiedAt.IsZero() || p.VerifiedAt.Location() != time.UTC:
		return errors.New("node-app-attest-key: verified_at is not a UTC time")
	case !isHex64(p.AttestationSHA256):
		return errors.New("node-app-attest-key: attestation_sha256 is not 64 lowercase hex characters")
	}
	return p.RequestedBy.validate()
}

// validateNode: tenant_id is a tenant, and node_id is the canonical SPIFFE ID of the node this key digest names there.
func (p AppAttestKey) validateNode(nodeKeySPKISHA256 string) error {
	if !validNodeIDPart(p.TenantID) {
		return errors.New("node-app-attest-key: tenant_id is not a lowercase, non-nil UUID")
	}
	td, tenant, node, ok := ParseNodeSPIFFEID(p.NodeID)
	if !ok || tenant != p.TenantID {
		return errors.New("node-app-attest-key: node_id is not a node SPIFFE ID in this tenant")
	}
	want, err := NodeSEUUID(p.TenantID, nodeKeySPKISHA256)
	if err != nil || node != want {
		return errors.New("node-app-attest-key: node_id does not name the node key this statement is about")
	}
	if id, _ := NodeSPIFFEID(td, tenant, want); id != p.NodeID {
		return errors.New("node-app-attest-key: node_id is not in canonical form")
	}
	return nil
}

// validate: a node is named by the source address the door observed, a person by the session's email.
func (r AppAttestKeyRequester) validate() error {
	switch r.Kind {
	case "node":
		if _, err := netip.ParseAddr(r.Source); err != nil || r.Email != "" {
			return errors.New("node-app-attest-key: a node requester is named by the source address the door observed")
		}
	case "user":
		if r.Email == "" || r.Source != "" {
			return errors.New("node-app-attest-key: a user requester is named by the session's email")
		}
	default:
		return errors.New("node-app-attest-key: unknown requester kind")
	}
	return nil
}

// NewAppAttestKeyStatement builds the in-toto statement the platform signs. nodeKeySPKISHA256 is the node key's SPKI
// digest and keyIDHex the App Attest key id, both lowercase hex. The predicate is checked first, so nothing it would
// refuse to read is ever signed.
func NewAppAttestKeyStatement(nodeKeySPKISHA256, keyIDHex string, p AppAttestKey) ([]byte, error) {
	if !isHex64(nodeKeySPKISHA256) {
		return nil, errors.New("node-app-attest-key: the node key digest is not 64 lowercase hex characters")
	}
	kid, err := AppAttestKeyIDDigest(keyIDHex)
	if err != nil {
		return nil, fmt.Errorf("node-app-attest-key: %w", err)
	}
	if err := p.validate(nodeKeySPKISHA256); err != nil {
		return nil, err
	}
	pred, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	st, err := intoto.NewStatementV1(AppAttestKeyPredicateType, pred, map[string]cryptoutil.DigestSet{
		SubjectNodeKeySPKI:    {cryptoutil.DigestValue{Hash: crypto.SHA256}: nodeKeySPKISHA256},
		SubjectAppAttestKeyID: {cryptoutil.DigestValue{Hash: crypto.SHA256}: kid},
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(st)
}

// ParseAppAttestKeyStatement reads a statement exactly: the v1 statement type, this predicate type, the two subjects
// by name with one sha256 digest each, every predicate member by its exact name and no other, and the same checks
// the builder applies. Anything else is refused, never read around.
func ParseAppAttestKeyStatement(payload []byte) (AppAttestKeyStatement, error) {
	var none AppAttestKeyStatement
	if err := requireAll(payload, reflect.TypeOf(intoto.Statement{}), "statement"); err != nil {
		return none, err
	}
	var st intoto.Statement
	d := json.NewDecoder(bytes.NewReader(payload))
	d.DisallowUnknownFields()
	if err := d.Decode(&st); err != nil {
		return none, err
	}
	if st.Type != intoto.StatementTypeV1 || st.PredicateType != AppAttestKeyPredicateType {
		return none, errors.New("node-app-attest-key: not a v1 node-app-attest-key/v1 statement")
	}
	digests := map[string]string{}
	for _, s := range st.Subject {
		v, ok := s.Digest["sha256"]
		if len(s.Digest) != 1 || !ok || !isHex64(v) {
			return none, fmt.Errorf("node-app-attest-key: subject %q needs exactly one lowercase sha256 digest", s.Name)
		}
		if _, dup := digests[s.Name]; dup || (s.Name != SubjectNodeKeySPKI && s.Name != SubjectAppAttestKeyID) {
			return none, fmt.Errorf("node-app-attest-key: subject %q is repeated or not one of its names", s.Name)
		}
		digests[s.Name] = v
	}
	if len(digests) != 2 {
		return none, errors.New("node-app-attest-key: the statement needs both subjects")
	}
	p, err := decodeAppAttestKey(st.Predicate)
	if err != nil {
		return none, err
	}
	if err := p.validate(digests[SubjectNodeKeySPKI]); err != nil {
		return none, err
	}
	return AppAttestKeyStatement{NodeKeySPKISHA256: digests[SubjectNodeKeySPKI], AppAttestKeyIDDigest: digests[SubjectAppAttestKeyID], Predicate: p}, nil
}

// decodeAppAttestKey decodes the predicate with every member named exactly once by its exact name; requested_by's
// source and email are the only optional members.
func decodeAppAttestKey(raw json.RawMessage) (AppAttestKey, error) {
	var p AppAttestKey
	m, err := members(raw, "predicate")
	if err != nil {
		return p, err
	}
	want := []string{"tenant_id", "node_id", "app_id", "environment", "verified_at", "attestation_sha256", "requested_by"}
	if len(m) != len(want) {
		return p, errors.New("node-app-attest-key: the predicate has a member missing or one it does not name")
	}
	for _, n := range want {
		if v, ok := m[n]; !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return p, fmt.Errorf("node-app-attest-key: predicate.%s is missing or null", n)
		}
	}
	rb, err := members(m["requested_by"], "predicate.requested_by")
	if err != nil {
		return p, err
	}
	for n := range rb {
		if n != "kind" && n != "source" && n != "email" {
			return p, fmt.Errorf("node-app-attest-key: predicate.requested_by has member %q", n)
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, err
	}
	if !bytes.HasSuffix(bytes.TrimSpace(m["verified_at"]), []byte(`Z"`)) {
		return p, errors.New("node-app-attest-key: verified_at is not written in UTC")
	}
	return p, nil
}
