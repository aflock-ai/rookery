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

// Package credentialuse holds the two shapes of a brokered CI credential: the
// record a broker's record writer signs for each issuance (this file), and,
// beside it, the job-side credential-use attestor. Keeping both in one module
// is what stops them drifting (testifysec/judge
// docs/design/planned/ci-credential-brokers.md §8.1, #17468).
//
// The issuance record is built by judge-api, never by cilock: Attest refuses.
// It is not registered as a cilock attestor, so a verifier without this
// module decodes it as a raw attestation and rego sees the same JSON.
//
// A change to the predicate's shape bumps IssuanceVersion and IssuanceType in
// the same diff.
package credentialuse

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/invopop/jsonschema"
)

const (
	IssuanceName    = "ci-broker-issuance"
	IssuanceType    = "https://aflock.ai/attestations/ci-broker-issuance/v0.1"
	IssuanceVersion = "0.1"

	// GitHubIssuer is the only issuer a caller token may carry.
	GitHubIssuer = "https://token.actions.githubusercontent.com"
	// GitHubServerURL is the prefix of the github attestor's pipelineurl,
	// so the record's run subject equals the one every job collection has.
	GitHubServerURL = "https://github.com"

	KindIssuance    = "issuance"
	KindProxiedCall = "proxied-call"
	KindDenial      = "denial"

	BrokerB1 = "b1" // octo-sts, GitHub installation tokens
	BrokerB2 = "b2" // the Cloudflare Worker
	BrokerB3 = "b3" // the Envoy Gateway proxy routes
	BrokerB5 = "b5" // judge-api's CI test licences (entitlement-ci/v1)

	SubjectPipelinePrefix   = "pipelineurl:"
	SubjectCredentialPrefix = "ci-credential:" //nolint:gosec // G101: a subject name prefix; the value after it is a sha256, never a credential
)

// Caps. A record over any of them is refused, never truncated: the broker
// built it from a bounded request, so an over-cap record is a defect.
const (
	MaxRecordBytes = 32 * 1024
	MaxScopeBytes  = 4 * 1024
	MaxFieldBytes  = 512
)

// Issuance is the signed predicate, v0.1. Broker comes from the identity the
// record writer authenticated, never from the broker's request; Caller is the
// claims the record writer verified on the caller's own GitHub token.
type Issuance struct {
	Version  string `json:"version"`
	RecordID string `json:"record_id"`
	Kind     string `json:"kind"`
	Broker   string `json:"broker"`
	Caller   Caller `json:"caller"`
	// CallerTokenSHA256 is the sha256 of the caller token's bytes; the token
	// itself is never recorded.
	CallerTokenSHA256 string          `json:"caller_token_sha256"`
	Rule              string          `json:"rule"`
	Upstream          string          `json:"upstream"`
	Scope             json.RawMessage `json:"scope"`
	// ExpiresAt and TokenSHA256 describe the issued credential; an issuance
	// carries both, a proxied call or a denial neither.
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	TokenSHA256 string     `json:"token_sha256,omitempty"`
	RecordedAt  time.Time  `json:"recorded_at"`
}

// Caller is the GitHub Actions OIDC claims of the job that called the broker,
// as GitHub spells them (repository_id, run_id and run_attempt are strings
// there). Environment is empty for a job without one.
type Caller struct {
	Iss            string `json:"iss"`
	Aud            string `json:"aud"`
	Sub            string `json:"sub"`
	Repository     string `json:"repository"`
	RepositoryID   string `json:"repository_id"`
	JobWorkflowRef string `json:"job_workflow_ref"`
	WorkflowRef    string `json:"workflow_ref"`
	Ref            string `json:"ref"`
	RefProtected   bool   `json:"ref_protected"`
	Environment    string `json:"environment,omitempty"`
	EventName      string `json:"event_name"`
	RunID          string `json:"run_id"`
	RunAttempt     string `json:"run_attempt"`
	Sha            string `json:"sha"`
	Jti            string `json:"jti"`
	Exp            int64  `json:"exp"`
}

var (
	uuidV4     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	hex64      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hex40      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	decimal    = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	repository = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

// Decode reads one record strictly (see StrictUnmarshal) and validates it.
func Decode(b []byte) (Issuance, error) {
	var p Issuance
	if err := StrictUnmarshal(b, &p, MaxRecordBytes); err != nil {
		return Issuance{}, err
	}
	if err := Validate(p); err != nil {
		return Issuance{}, err
	}
	return p, nil
}

// Validate checks every field of a built predicate.
func Validate(p Issuance) error {
	if p.Version != IssuanceVersion {
		return fmt.Errorf("version %q is not %q", p.Version, IssuanceVersion)
	}
	if !uuidV4.MatchString(p.RecordID) {
		return fmt.Errorf("record_id %q is not a lowercase UUIDv4", p.RecordID)
	}
	switch p.Broker {
	case BrokerB1, BrokerB2, BrokerB3, BrokerB5:
	default:
		return fmt.Errorf("broker %q is not b1, b2, b3 or b5", p.Broker)
	}
	if err := ValidateCaller(p.Caller); err != nil {
		return err
	}
	if !hex64.MatchString(p.CallerTokenSHA256) {
		return errors.New("caller_token_sha256 is not 64 lowercase hex")
	}
	for name, v := range map[string]string{"rule": p.Rule, "upstream": p.Upstream} {
		if err := text(name, v); err != nil {
			return err
		}
	}
	if err := validateScope(p.Scope); err != nil {
		return err
	}
	if p.RecordedAt.IsZero() {
		return errors.New("recorded_at is missing")
	}
	return validateKind(p)
}

// validateKind holds an issuance to naming what it issued, and a proxied
// call or a denial to naming nothing.
func validateKind(p Issuance) error {
	switch p.Kind {
	case KindIssuance:
		if p.ExpiresAt == nil || p.ExpiresAt.IsZero() {
			return errors.New("an issuance names its credential's expires_at")
		}
		if !hex64.MatchString(p.TokenSHA256) {
			return errors.New("an issuance's token_sha256 is not 64 lowercase hex")
		}
	case KindProxiedCall, KindDenial:
		if p.ExpiresAt != nil || p.TokenSHA256 != "" {
			return fmt.Errorf("a %s issues nothing and carries no expires_at or token_sha256", p.Kind)
		}
	default:
		return fmt.Errorf("kind %q is not issuance, proxied-call or denial", p.Kind)
	}
	return nil
}

// ValidateCaller checks the verified claims of a caller token: the GitHub
// issuer exactly, and every claim a broker rule or a policy pins present and
// well-formed.
func ValidateCaller(c Caller) error {
	if c.Iss != GitHubIssuer {
		return fmt.Errorf("caller iss %q is not %s", c.Iss, GitHubIssuer)
	}
	for name, v := range map[string]string{
		"aud": c.Aud, "sub": c.Sub, "job_workflow_ref": c.JobWorkflowRef,
		"workflow_ref": c.WorkflowRef, "ref": c.Ref, "event_name": c.EventName, "jti": c.Jti,
	} {
		if err := text("caller "+name, v); err != nil {
			return err
		}
	}
	if c.Environment != "" {
		if err := text("caller environment", c.Environment); err != nil {
			return err
		}
	}
	if !repository.MatchString(c.Repository) || strings.Contains(c.Repository, "..") {
		return fmt.Errorf("caller repository %q is not owner/name", c.Repository)
	}
	for name, v := range map[string]string{"repository_id": c.RepositoryID, "run_id": c.RunID, "run_attempt": c.RunAttempt} {
		if !decimal.MatchString(v) {
			return fmt.Errorf("caller %s %q is not a positive decimal", name, v)
		}
	}
	if !hex40.MatchString(c.Sha) {
		return fmt.Errorf("caller sha %q is not 40 lowercase hex", c.Sha)
	}
	if c.Exp <= 0 {
		return errors.New("caller exp is missing")
	}
	return nil
}

func text(name, v string) error {
	if v == "" {
		return fmt.Errorf("%s is empty", name)
	}
	if len(v) > MaxFieldBytes {
		return fmt.Errorf("%s is %d bytes, over the %d cap", name, len(v), MaxFieldBytes)
	}
	if strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return fmt.Errorf("%s holds a control character", name)
	}
	return nil
}

func validateScope(s json.RawMessage) error {
	if len(s) > MaxScopeBytes {
		return fmt.Errorf("scope is %d bytes, over the %d cap", len(s), MaxScopeBytes)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(s, &obj); err != nil || obj == nil {
		return errors.New("scope is not a JSON object")
	}
	return nil
}

// PipelineURL is the github attestor's pipelineurl for a run
// (plugins/attestors/github/github.go: <server>/<repository>/actions/runs/<id>).
func PipelineURL(repository, runID string) string {
	return GitHubServerURL + "/" + repository + "/actions/runs/" + runID
}

// CollectionName is the name of the collection that holds a broker's record,
// and so the policy step that requires it.
func CollectionName(broker string) string { return "ci-broker-" + broker }

// SubjectsOf returns the record's subjects: the caller's run by its
// pipelineurl (sha256 of the URL, as the github attestor computes it), and,
// for an issuance, the credential by its token hash.
func SubjectsOf(p Issuance) (map[string]cryptoutil.DigestSet, error) {
	url := PipelineURL(p.Caller.Repository, p.Caller.RunID)
	run, err := cryptoutil.CalculateDigestSetFromBytes([]byte(url), []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
	if err != nil {
		return nil, fmt.Errorf("pipelineurl digest: %w", err)
	}
	subjects := map[string]cryptoutil.DigestSet{SubjectPipelinePrefix + url: run}
	if p.Kind == KindIssuance {
		subjects[SubjectCredentialPrefix+p.TokenSHA256] = cryptoutil.DigestSet{
			cryptoutil.DigestValue{Hash: crypto.SHA256}: p.TokenSHA256,
		}
	}
	return subjects, nil
}

// Attestor carries an Issuance inside an attestation collection. It
// marshals as the bare predicate.
type Attestor struct {
	Issuance
}

var (
	_ attestation.Attestor  = &Attestor{}
	_ attestation.Subjecter = &Attestor{}
)

func NewAttestor(p Issuance) *Attestor { return &Attestor{Issuance: p} }

func (a *Attestor) Name() string                 { return IssuanceName }
func (a *Attestor) Type() string                 { return IssuanceType }
func (a *Attestor) RunType() attestation.RunType { return attestation.PostProductRunType }

// Attest refuses: the record writer builds this predicate from a verified
// request, and no job may produce one.
func (a *Attestor) Attest(*attestation.AttestationContext) error {
	return errors.New("ci-broker-issuance is signed by the record writer, never attested by a job")
}

// Schema is the predicate struct reflected, so every signed field is in it.
func (a *Attestor) Schema() *jsonschema.Schema { return jsonschema.Reflect(&Issuance{}) }

// Subjects is SubjectsOf, or none for a record that cannot build them.
func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	s, err := SubjectsOf(a.Issuance)
	if err != nil {
		return nil
	}
	return s
}
