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
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/invopop/jsonschema"
)

// node-builder-grant/v1 is the platform's signed statement that a tenant admin granted one registered node the
// builder role, or revoked that grant (docs/design/planned/cilockd-builder-grant-p2.md G3; the record is
// cilockd-slsa-build-l3.md §4.5). A revocation is a second statement with the same grant_id and revoked_at set.
const (
	// NodeBuilderGrantPredicateType names the predicate. A change to NodeBuilderGrant's shape bumps the version here
	// and in NodeBuilderGrantSchema in the same diff.
	NodeBuilderGrantPredicateType = "https://pushgate.dev/attestations/node-builder-grant/v1"
	// SubjectNodeRegistration's digest is the hex of the registration's gitoid (gitoid:blob:sha256:<hex>): the
	// grant is about exactly one registration.
	SubjectNodeRegistration = "node-registration"
	// GrantAttestationAdminOwnedRunner is the one attestation a grant carries in v1: the admin attests that every
	// runner it names is an instance or group runner the admin controls, never a project runner (L3 doc Q2).
	GrantAttestationAdminOwnedRunner = "admin-owned-runner"
)

// NodeBuilderGrant is the predicate. Exactly one of RunnerIDs and GitHubGroups is set, by CIKind; RevokedAt and
// RevokedReason are set together, on a revocation only.
type NodeBuilderGrant struct {
	GrantID  string `json:"grant_id" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	TenantID string `json:"tenant_id" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	// NodeID is the node's SPIFFE ID in the tenant.
	NodeID        string `json:"node_id" jsonschema:"pattern=^spiffe://[a-z0-9._-]+/tenant/[0-9a-f-]{36}/node/[0-9a-f-]{36}$"`
	Pool          string `json:"pool"` // pattern set in JSONSchemaExtend: a comma cannot sit in a jsonschema tag
	CIKind        string `json:"ci_kind" jsonschema:"enum=gitlab,enum=github"`
	CIInstanceURL string `json:"ci_instance_url"`
	// RunnerIDs are GitLab runner ids, decimal, for ci_kind gitlab.
	RunnerIDs []string `json:"runner_ids,omitempty"`
	// GitHubGroups are runner group and repository pairs, for ci_kind github (L3 doc 5.8).
	GitHubGroups       []GitHubRunnerGroup `json:"github_groups,omitempty"`
	RunnerConfigSHA256 string              `json:"runner_config_sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	// RefAllowlist holds full refs or path.Match patterns over them (refs/heads/main, refs/tags/v*).
	RefAllowlist []string `json:"ref_allowlist" jsonschema:"minItems=1"`
	// PoolMaxAgeS is GitHub Mode A's oldest pre-created container age in seconds; 0 for gitlab.
	PoolMaxAgeS        int64      `json:"pool_max_age_s"`
	GrantedAt          time.Time  `json:"granted_at"`
	GrantedBy          string     `json:"granted_by" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	GrantedAAL         string     `json:"granted_aal" jsonschema:"enum=aal2"`
	GrantedAttestation string     `json:"granted_attestation" jsonschema:"enum=admin-owned-runner"`
	RevokedAt          *time.Time `json:"revoked_at,omitempty"`
	RevokedReason      string     `json:"revoked_reason,omitempty"`
}

// GitHubRunnerGroup is one runner group a GitHub grant admits, for one repository.
type GitHubRunnerGroup struct {
	RunnerGroupID string `json:"runner_group_id"` // pattern set in JSONSchemaExtend
	Repository    string `json:"repository" jsonschema:"pattern=^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"`
}

// NodeBuilderGrantStatement is a parsed statement: the registration it is about and the predicate.
type NodeBuilderGrantStatement struct {
	RegistrationGitoid string
	Predicate          NodeBuilderGrant
}

// Revoked reports whether this statement revokes its grant.
func (s NodeBuilderGrantStatement) Revoked() bool { return s.Predicate.RevokedAt != nil }

var (
	grantPoolRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	runnerIDRE    = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	githubRepoRE  = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	registrationG = regexp.MustCompile(`^gitoid:blob:(sha256):([0-9a-f]{64})$`)
)

const (
	maxGrantRunners  = 256
	maxGrantRefs     = 64
	maxGrantRefLen   = 255
	maxRevokedReason = 500
)

// NodeBuilderGrantSchema is the JSON Schema of the predicate.
func NodeBuilderGrantSchema() *jsonschema.Schema { return jsonschema.Reflect(&NodeBuilderGrant{}) }

// schemaString is the JSON Schema string type.
const schemaString = "string"

// The predicate members the schema's conditional rules and the parser name more than once.
const (
	memberRunnerIDs     = "runner_ids"
	memberGitHubGroups  = "github_groups"
	memberRevokedAt     = "revoked_at"
	memberRevokedReason = "revoked_reason"
)

// JSONSchemaExtend sets the patterns whose quantifiers hold a comma, which a jsonschema struct tag would split, and
// the rules a struct tag cannot say: which runner list each ci_kind names, and that revoked_at and revoked_reason
// come together. The parser enforces the same rules; the schema states them for a reader that has only the schema.
func (NodeBuilderGrant) JSONSchemaExtend(s *jsonschema.Schema) {
	s.Properties.Set("pool", &jsonschema.Schema{Type: schemaString, Pattern: grantPoolRE.String()})
	// Both runner lists: 1 to 256 entries, none repeated; a runner id is a positive decimal without leading zeros.
	minRunners, maxRunners := uint64(1), uint64(maxGrantRunners)
	s.Properties.Set(memberRunnerIDs, &jsonschema.Schema{Type: "array", MinItems: &minRunners, MaxItems: &maxRunners, UniqueItems: true,
		Items: &jsonschema.Schema{Type: schemaString, Pattern: runnerIDRE.String()}})
	if groups, ok := s.Properties.Get(memberGitHubGroups); ok {
		groups.MinItems, groups.MaxItems, groups.UniqueItems = &minRunners, &maxRunners, true
	}
	ciKind := func(kind string) *jsonschema.Schema {
		props := jsonschema.NewProperties()
		props.Set("ci_kind", &jsonschema.Schema{Const: kind})
		return &jsonschema.Schema{Required: []string{"ci_kind"}, Properties: props}
	}
	poolMaxAge := func(limit *jsonschema.Schema) *jsonschema.Schema {
		props := jsonschema.NewProperties()
		props.Set("pool_max_age_s", limit)
		return &jsonschema.Schema{Properties: props}
	}
	s.AllOf = append(s.AllOf,
		&jsonschema.Schema{If: ciKind(ciKindGitLab), Then: &jsonschema.Schema{AllOf: []*jsonschema.Schema{
			{Required: []string{memberRunnerIDs}},
			{Not: &jsonschema.Schema{Required: []string{memberGitHubGroups}}},
			poolMaxAge(&jsonschema.Schema{Const: 0}),
		}}},
		&jsonschema.Schema{If: ciKind(ciKindGitHub), Then: &jsonschema.Schema{AllOf: []*jsonschema.Schema{
			{Required: []string{memberGitHubGroups}},
			{Not: &jsonschema.Schema{Required: []string{memberRunnerIDs}}},
			poolMaxAge(&jsonschema.Schema{Minimum: "1"}),
		}}},
	)
	s.DependentRequired = map[string][]string{memberRevokedAt: {memberRevokedReason}, memberRevokedReason: {memberRevokedAt}}
}

// JSONSchemaExtend sets runner_group_id's pattern, for the same reason.
func (GitHubRunnerGroup) JSONSchemaExtend(s *jsonschema.Schema) {
	s.Properties.Set("runner_group_id", &jsonschema.Schema{Type: schemaString, Pattern: runnerIDRE.String()})
}

func (p NodeBuilderGrant) validate() error {
	if err := p.validateIdentity(); err != nil {
		return err
	}
	if !grantPoolRE.MatchString(p.Pool) {
		return errors.New("node-builder-grant: pool is not a short lowercase name")
	}
	if err := validCIInstanceURL(p.CIInstanceURL); err != nil {
		return err
	}
	if err := p.validateRunners(); err != nil {
		return err
	}
	if !isHex64(p.RunnerConfigSHA256) {
		return errors.New("node-builder-grant: runner_config_sha256 is not 64 lowercase hex characters")
	}
	if err := validRefAllowlist(p.RefAllowlist); err != nil {
		return err
	}
	switch {
	case p.GrantedAt.IsZero() || p.GrantedAt.Location() != time.UTC:
		return errors.New("node-builder-grant: granted_at is not a UTC time")
	case p.GrantedAAL != assuranceAAL2:
		return errors.New("node-builder-grant: a grant is made only at aal2")
	case p.GrantedAttestation != GrantAttestationAdminOwnedRunner:
		return errors.New("node-builder-grant: granted_attestation is not admin-owned-runner")
	}
	return p.validateRevocation()
}

// validateIdentity: the ids are UUIDs, and node_id is a canonical node SPIFFE ID in the grant's tenant.
func (p NodeBuilderGrant) validateIdentity() error {
	if !validNodeIDPart(p.GrantID) || !validNodeIDPart(p.TenantID) || !validNodeIDPart(p.GrantedBy) {
		return errors.New("node-builder-grant: grant_id, tenant_id and granted_by must be lowercase, non-nil UUIDs")
	}
	td, tenant, node, ok := ParseNodeSPIFFEID(p.NodeID)
	if !ok || tenant != p.TenantID {
		return errors.New("node-builder-grant: node_id is not a node SPIFFE ID in this tenant")
	}
	if id, _ := NodeSPIFFEID(td, tenant, node); id != p.NodeID {
		return errors.New("node-builder-grant: node_id is not in canonical form")
	}
	return nil
}

const (
	ciKindGitLab = "gitlab"
	ciKindGitHub = "github"
)

func (p NodeBuilderGrant) validateRunners() error {
	switch p.CIKind {
	case ciKindGitLab:
		return p.validateGitLabRunners()
	case ciKindGitHub:
		return p.validateGitHubGroups()
	default:
		return errors.New("node-builder-grant: ci_kind is neither gitlab nor github")
	}
}

func (p NodeBuilderGrant) validateGitLabRunners() error {
	if len(p.GitHubGroups) != 0 || len(p.RunnerIDs) == 0 || len(p.RunnerIDs) > maxGrantRunners {
		return errors.New("node-builder-grant: a gitlab grant names 1 to 256 runner_ids and no github_groups")
	}
	if p.PoolMaxAgeS != 0 {
		return errors.New("node-builder-grant: pool_max_age_s is for github grants only")
	}
	seen := map[string]bool{}
	for _, id := range p.RunnerIDs {
		if !runnerIDRE.MatchString(id) || seen[id] {
			return fmt.Errorf("node-builder-grant: runner id %q is not a positive decimal or is repeated", id)
		}
		seen[id] = true
	}
	return nil
}

func (p NodeBuilderGrant) validateGitHubGroups() error {
	if len(p.RunnerIDs) != 0 || len(p.GitHubGroups) == 0 || len(p.GitHubGroups) > maxGrantRunners {
		return errors.New("node-builder-grant: a github grant names 1 to 256 github_groups and no runner_ids")
	}
	if p.PoolMaxAgeS <= 0 {
		return errors.New("node-builder-grant: a github grant needs a positive pool_max_age_s")
	}
	seen := map[GitHubRunnerGroup]bool{}
	for _, g := range p.GitHubGroups {
		if !runnerIDRE.MatchString(g.RunnerGroupID) || !githubRepoRE.MatchString(g.Repository) || seen[g] {
			return fmt.Errorf("node-builder-grant: github group %q/%q is malformed or repeated", g.RunnerGroupID, g.Repository)
		}
		seen[g] = true
	}
	return nil
}

func (p NodeBuilderGrant) validateRevocation() error {
	switch {
	case p.RevokedAt == nil && p.RevokedReason == "":
		return nil
	case p.RevokedAt == nil || p.RevokedReason == "":
		return errors.New("node-builder-grant: revoked_at and revoked_reason are set together")
	case p.RevokedAt.Location() != time.UTC || p.RevokedAt.Before(p.GrantedAt):
		return errors.New("node-builder-grant: revoked_at is not a UTC time at or after granted_at")
	case len(p.RevokedReason) > maxRevokedReason || !utf8.ValidString(p.RevokedReason) || strings.ContainsFunc(p.RevokedReason, isControl):
		return errors.New("node-builder-grant: revoked_reason is over 500 bytes or holds a control character")
	}
	return nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) }

// validCIInstanceURL: an https URL with a lowercase host, no userinfo, query or fragment, no trailing slash, and a
// port only when it is not the default, written 1 to 65535 without leading zeros, so one instance has one spelling.
// A GitLab under a relative root keeps its path.
func validCIInstanceURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Opaque != "" || u.User != nil || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || strings.HasSuffix(raw, "/") || u.String() != raw ||
		u.Host != strings.ToLower(u.Host) || !canonicalPort(u) {
		return errors.New("node-builder-grant: ci_instance_url is not a canonical https URL without a trailing slash")
	}
	return nil
}

// canonicalPort: no port, or one that is not 443, 1 to 65535, with no leading zero. An empty port ("host:") is a
// second spelling of no port, and ":0443" of ":443".
func canonicalPort(u *url.URL) bool {
	port := u.Port()
	if port == "" {
		return !strings.HasSuffix(u.Host, ":")
	}
	n, err := strconv.Atoi(port)
	return err == nil && port[0] != '0' && n != 443 && n <= 65535
}

// validRefAllowlist: full branch or tag refs, each a valid path.Match pattern; a merge-request or pull ref never
// appears, so it can never match (G6).
func validRefAllowlist(refs []string) error {
	if len(refs) == 0 || len(refs) > maxGrantRefs {
		return errors.New("node-builder-grant: ref_allowlist holds 1 to 64 refs")
	}
	seen := map[string]bool{}
	for _, r := range refs {
		if seen[r] || len(r) > maxGrantRefLen || !utf8.ValidString(r) || strings.ContainsFunc(r, isControl) ||
			!(strings.HasPrefix(r, "refs/heads/") || strings.HasPrefix(r, "refs/tags/")) {
			return fmt.Errorf("node-builder-grant: ref %q is repeated or not a full branch or tag ref", r)
		}
		if _, err := path.Match(r, ""); err != nil {
			return fmt.Errorf("node-builder-grant: ref %q is not a valid pattern", r)
		}
		seen[r] = true
	}
	return nil
}

// NewNodeBuilderGrantStatement builds the in-toto statement the platform signs for a grant or a revocation. The
// predicate is checked first, so nothing the parser would refuse is ever signed.
func NewNodeBuilderGrantStatement(registrationGitoid string, p NodeBuilderGrant) ([]byte, error) {
	m := registrationG.FindStringSubmatch(registrationGitoid)
	if m == nil {
		return nil, errors.New("node-builder-grant: the registration gitoid is not gitoid:blob:sha256:<64 lowercase hex>")
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	pred, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	// The gitoid names its own digest algorithm; the registry resolves the name.
	dv, err := cryptoutil.DigestValueFromString(m[1])
	if err != nil {
		return nil, fmt.Errorf("node-builder-grant: %w", err)
	}
	st, err := intoto.NewStatementV1(NodeBuilderGrantPredicateType, pred, map[string]cryptoutil.DigestSet{
		SubjectNodeRegistration: {dv: m[2]},
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(st)
}

// ParseNodeBuilderGrantStatement reads a statement exactly: the v1 statement type, this predicate type, one
// node-registration subject with one sha256 digest, every predicate member by its exact name, and the builder's
// checks. Anything else is refused, never read around.
func ParseNodeBuilderGrantStatement(payload []byte) (NodeBuilderGrantStatement, error) {
	var none NodeBuilderGrantStatement
	if err := requireAll(payload, reflect.TypeOf(intoto.Statement{}), "statement"); err != nil {
		return none, err
	}
	var st intoto.Statement
	d := json.NewDecoder(bytes.NewReader(payload))
	d.DisallowUnknownFields()
	if err := d.Decode(&st); err != nil {
		return none, err
	}
	if st.Type != intoto.StatementTypeV1 || st.PredicateType != NodeBuilderGrantPredicateType {
		return none, errors.New("node-builder-grant: not a v1 node-builder-grant/v1 statement")
	}
	if len(st.Subject) != 1 || st.Subject[0].Name != SubjectNodeRegistration {
		return none, errors.New("node-builder-grant: the statement needs exactly one node-registration subject")
	}
	v, ok := st.Subject[0].Digest["sha256"]
	if len(st.Subject[0].Digest) != 1 || !ok || !isHex64(v) {
		return none, errors.New("node-builder-grant: the subject needs exactly one lowercase sha256 digest")
	}
	p, err := decodeNodeBuilderGrant(st.Predicate)
	if err != nil {
		return none, err
	}
	if err := p.validate(); err != nil {
		return none, err
	}
	return NodeBuilderGrantStatement{RegistrationGitoid: "gitoid:blob:sha256:" + v, Predicate: p}, nil
}

// decodeNodeBuilderGrant decodes the predicate with every required member present once, non-null, and no member
// it does not name; times must be written in UTC.
func decodeNodeBuilderGrant(raw json.RawMessage) (NodeBuilderGrant, error) {
	var p NodeBuilderGrant
	m, err := members(raw, "predicate")
	if err != nil {
		return p, err
	}
	if err := checkGrantMembers(m); err != nil {
		return p, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, err
	}
	p.GrantedAt = p.GrantedAt.UTC()
	if p.RevokedAt != nil {
		t := p.RevokedAt.UTC()
		p.RevokedAt = &t
	}
	return p, nil
}

// checkGrantMembers: every required member present once and non-null, no member the predicate does not name, an
// optional member never null or empty, github_groups entries exact, and times written in UTC.
func checkGrantMembers(m map[string]json.RawMessage) error {
	required := []string{"grant_id", "tenant_id", "node_id", "pool", "ci_kind", "ci_instance_url", "runner_config_sha256",
		"ref_allowlist", "pool_max_age_s", "granted_at", "granted_by", "granted_aal", "granted_attestation"}
	optional := map[string]bool{memberRunnerIDs: true, memberGitHubGroups: true, memberRevokedAt: true, memberRevokedReason: true}
	for _, n := range required {
		if v, ok := m[n]; !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return fmt.Errorf("node-builder-grant: predicate.%s is missing or null", n)
		}
	}
	for n, v := range m {
		if !optional[n] && !contains(required, n) {
			return fmt.Errorf("node-builder-grant: predicate has member %q", n)
		}
		if optional[n] && emptyJSON(v) {
			return fmt.Errorf("node-builder-grant: predicate.%s is null or empty; omit it instead", n)
		}
	}
	if err := exactGroupMembers(m[memberGitHubGroups]); err != nil {
		return err
	}
	for _, g := range []string{"granted_at", memberRevokedAt} {
		if v, ok := m[g]; ok && !bytes.HasSuffix(bytes.TrimSpace(v), []byte(`Z"`)) {
			return fmt.Errorf("node-builder-grant: %s is not written in UTC", g)
		}
	}
	return nil
}

// emptyJSON reports whether a member's value is null, an empty array or an empty string, however it is spelled.
func emptyJSON(v json.RawMessage) bool {
	var x any
	if err := json.Unmarshal(v, &x); err != nil {
		return false // the decoder refuses it later
	}
	switch t := x.(type) {
	case nil:
		return true
	case []any:
		return len(t) == 0
	case string:
		return t == ""
	}
	return false
}

// exactGroupMembers: every github_groups entry has exactly runner_group_id and repository, by their exact names.
// Go's decoder would otherwise read REPOSITORY as repository.
func exactGroupMembers(raw json.RawMessage) error {
	if raw == nil {
		return nil
	}
	var groups []json.RawMessage
	if err := json.Unmarshal(raw, &groups); err != nil {
		return errors.New("node-builder-grant: github_groups is not an array")
	}
	for i, g := range groups {
		m, err := members(g, fmt.Sprintf("predicate.github_groups[%d]", i))
		if err != nil {
			return err
		}
		_, a := m["runner_group_id"]
		_, b := m["repository"]
		if !a || !b || len(m) != 2 {
			return fmt.Errorf("node-builder-grant: github_groups[%d] needs exactly runner_group_id and repository", i)
		}
	}
	return nil
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
