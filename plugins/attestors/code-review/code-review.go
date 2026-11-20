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

// Package code_review records the result of a direct code review: one
// reviewer session's verdict on one exact diff (base..head), run under a
// reviewer configuration read from the default branch. The runner (`jade
// review worker-run` on a mint worker) writes the result as JSON; this
// attestor reads it, checks its shape, and exports it as its own bare in-toto
// statement (never inside a collection), with one subject: the reviewed head,
// named <Type>/commithash:<head> with digest sha1=<head>, which is the
// commitSubject a policy external binds on.
//
// The predicate is the one the formal model fixes (formal/direct-review,
// `Direct.run`): what the policy at the gate reads is exactly what the
// runner produced, never recomputed here. The attestor refuses a result
// that cannot describe one review (shas not 40-hex, a verdict outside the
// three, a scope outside full|partial, a configuration source other than
// the default branch), so the predicate's shape is checked once, at
// signing, and the policy's conjuncts hold against well-formed data.
package code_review

import (
	"bytes"
	"crypto"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/invopop/jsonschema"
)

//go:embed detector.yaml
var detectorYAML []byte

const (
	Name    = "code-review"
	Type    = "https://aflock.ai/attestations/code-review/v0.1"
	RunType = attestation.PreMaterialRunType

	// ResultEnv names the runner's result file when no flag is given.
	ResultEnv = "CODE_REVIEW_RESULT"

	// The verdicts and scopes the runner writes (judge
	// jade/internal/reviewworker).
	VerdictApproved         = "APPROVED"
	VerdictChangesRequested = "CHANGES_REQUESTED"
	VerdictIncomplete       = "INCOMPLETE"
	ScopeFull               = "full"
	ScopePartial            = "partial"
	SourceDefaultBranch     = "default-branch"
)

var (
	_ attestation.Attestor  = &Attestor{}
	_ attestation.Subjecter = &Attestor{}
	_ attestation.Exporter  = &Attestor{}

	shaRe    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	digestRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Config is the reviewer configuration the round ran under.
type Config struct {
	Source       string `json:"source"`
	MainSha      string `json:"mainSha"`
	PromptDigest string `json:"promptDigest"`
	RubricDigest string `json:"rubricDigest"`
	Model        string `json:"model"`
	Effort       string `json:"effort"`
	// ThreatModel and ThreatModelDigest: which threat model the reviewer was
	// given after the rubric, and the sha256 of its instructions.
	ThreatModel       string `json:"threatModel"`
	ThreatModelDigest string `json:"threatModelDigest"`
	// RequestedModel is the id the runner asked for; ServedModel is the id the
	// upstream's own event stream reported, and ServedModelSource the event
	// that carried it. ServedModel is empty when the stream reported none.
	RequestedModel    string `json:"requestedModel"`
	ServedModel       string `json:"servedModel"`
	ServedModelSource string `json:"servedModelSource"`
}

// Execution is how the reviewer process ran.
type Execution struct {
	ShellTool  bool   `json:"shellTool"`
	Sandbox    string `json:"sandbox"`
	DiffInline bool   `json:"diffInline"`
	Checkout   string `json:"checkout"`
}

// Reviewer is the session that reviewed: the pooled account and the model's
// session id. The signing agent is the envelope's, not a predicate field.
type Reviewer struct {
	Account string `json:"account"`
	Session string `json:"session"`
}

// Requester is the lane that asked, recorded so the policy can refuse a
// review signed for the pusher's own agent or session.
type Requester struct {
	Agent   string `json:"agent"`
	Session string `json:"session"`
}

// Approval marks a result as a person's approval of the head, not a worker's
// review (docs/design/planned/review-human-approval.md). Kind is review (the
// person read the diff) or bypass (the person accepted the commit without a
// review). The signer's certificate, not this block, says who the person is.
type Approval struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
}

// approvalKey is the top-level member that marks a result as a person's approval.
const approvalKey = "approval"

const (
	ApprovalReview = "review"
	ApprovalBypass = "bypass"
)

// Attestor is the predicate. Its exported fields are the runner's result,
// copied field for field once validated.
type Attestor struct {
	resultFlag string

	Head             string         `json:"head"`
	Base             string         `json:"base"`
	Verdict          string         `json:"verdict"`
	Severity         string         `json:"severity"`
	Scope            string         `json:"scope"`
	Config           Config         `json:"config"`
	Execution        Execution      `json:"execution"`
	Reviewer         Reviewer       `json:"reviewer"`
	Requester        Requester      `json:"requester"`
	TranscriptDigest string         `json:"transcriptDigest"`
	FindingsDigest   string         `json:"findingsDigest"`
	CodexExit        int            `json:"codexExit"`
	Reason           string         `json:"reason"`
	DiffBytes        int            `json:"diffBytes"`
	Worker           string         `json:"worker"`
	StartedAt        int64          `json:"startedAt"`
	FinishedAt       int64          `json:"finishedAt"`
	Phases           map[string]int `json:"phases"`
	// Approval is set only on a person's approval, which carries no worker
	// configuration, execution or sessions.
	Approval *Approval `json:"approval,omitempty"`
	// TimeVerified is FinishedAt as RFC 3339: the signed time a gate orders
	// attestations for one head by (the newest decides; attestation/policy
	// external_latest.go reads predicate.timeVerified). It is derived from
	// the runner's result, so the field cannot disagree with finishedAt.
	TimeVerified string `json:"timeVerified"`
}

type Option func(*Attestor)

// WithResult names the runner's result JSON.
func WithResult(path string) Option { return func(a *Attestor) { a.resultFlag = path } }

func New(opts ...Option) *Attestor {
	a := &Attestor{}
	for _, o := range opts {
		o(a)
	}
	return a
}

func init() {
	detection.Register(Name, detectorYAML)
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor {
		return New()
	},
		registry.StringConfigOption(
			"result",
			"Path of the runner's review result JSON (`jade review worker-run` prints it as the review-result-json line). Default: $"+ResultEnv+".",
			"",
			func(a attestation.Attestor, val string) (attestation.Attestor, error) {
				att, ok := a.(*Attestor)
				if !ok {
					return a, fmt.Errorf("invalid attestor type: %T", a)
				}
				WithResult(val)(att)
				return att, nil
			},
		),
	)
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }
func (a *Attestor) Schema() *jsonschema.Schema   { return jsonschema.Reflect(&a) }

// Attest reads and validates the runner's result.
func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	path := a.resultFlag
	if path == "" {
		path = os.Getenv(ResultEnv)
	}
	if path == "" {
		return errors.New("code-review: no result file (set --attestor-code-review-result or $" + ResultEnv + ")")
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the runner's result file by flag or $CODE_REVIEW_RESULT
	if err != nil {
		return fmt.Errorf("code-review: %w", err)
	}
	if err := a.Load(raw); err != nil {
		return fmt.Errorf("code-review: %s: %w", path, err)
	}
	return nil
}

// Load parses a runner result and refuses one that cannot describe one
// review. The checks are the predicate's shape, not the policy's verdict:
// an INCOMPLETE or CHANGES_REQUESTED result is recorded as it is.
func (a *Attestor) Load(raw []byte) error {
	// A person's approval has its own shape, chosen by the presence of the
	// approval key; a worker result is held to the worker's.
	var probe map[string]json.RawMessage
	if json.Unmarshal(raw, &probe) == nil {
		if _, ok := probe[approvalKey]; ok {
			return a.loadApproval(raw)
		}
	}
	// A field the attestor does not know is refused, never dropped: the
	// signed predicate is the runner's result field for field.
	var r Attestor
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return fmt.Errorf("result is not a code-review result: %w", err)
	}
	if err := r.shape(); err != nil {
		return err
	}
	r.TimeVerified = time.Unix(r.FinishedAt, 0).UTC().Format(time.RFC3339)
	flag := a.resultFlag
	*a = r
	a.resultFlag = flag
	return nil
}

// approvalFields are the top-level members a person's approval may carry.
var approvalFields = map[string]bool{
	"head": true, "base": true, "verdict": true, "severity": true, "scope": true,
	approvalKey: true, "startedAt": true, "finishedAt": true,
}

// approvalRequiredFields are what a person's approval must state.
var approvalRequiredFields = [][]string{
	{"head"}, {"verdict"}, {"severity"}, {"scope"}, {approvalKey, "kind"}, {approvalKey, "reason"}, {"finishedAt"},
}

// loadApproval reads a person's approval. The worker's configuration,
// execution and session fields are absent by design; the unknown-field refusal
// is the same, so a result cannot smuggle a claim the policy would not read.
func (a *Attestor) loadApproval(raw []byte) error {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		return fmt.Errorf("result is not a code-review approval: %w", err)
	}
	for k := range keys {
		if !approvalFields[k] {
			return fmt.Errorf("approval field %q is not one a person's approval carries (a worker's configuration, execution and sessions are not claimed by a person)", k)
		}
	}
	for _, path := range approvalRequiredFields {
		if err := requirePath(raw, path); err != nil {
			return err
		}
	}
	var r Attestor
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return fmt.Errorf("result is not a code-review approval: %w", err)
	}
	if err := r.approvalShape(); err != nil {
		return err
	}
	r.TimeVerified = time.Unix(r.FinishedAt, 0).UTC().Format(time.RFC3339)
	flag := a.resultFlag
	*a = r
	a.resultFlag = flag
	return nil
}

// requirePath refuses a result whose member at path is absent or null.
func requirePath(raw []byte, path []string) error {
	cur := raw
	for i, key := range path {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(cur, &obj); err != nil || obj == nil {
			return fmt.Errorf("approval field %s is not an object", strings.Join(path[:i], "."))
		}
		v, ok := obj[key]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return fmt.Errorf("approval field %s is missing or null", strings.Join(path[:i+1], "."))
		}
		cur = v
	}
	return nil
}

// approvalShape is the person's-approval counterpart of shape.
func (r *Attestor) approvalShape() error {
	if r.Approval == nil {
		return errors.New("approval is not an object")
	}
	checks := []struct {
		bad bool
		msg string
	}{
		{!shaRe.MatchString(r.Head), "head is not a 40-hex commit"},
		{r.Base != "" && !shaRe.MatchString(r.Base), "base is not a 40-hex commit"},
		{r.Verdict != VerdictApproved && r.Verdict != VerdictChangesRequested,
			fmt.Sprintf("an approval's verdict %q is not APPROVED or CHANGES_REQUESTED", r.Verdict)},
		{r.Severity == "", "severity is empty"},
		{r.Approval.Kind != ApprovalReview && r.Approval.Kind != ApprovalBypass,
			fmt.Sprintf("approval.kind %q is not review or bypass", r.Approval.Kind)},
		{strings.TrimSpace(r.Approval.Reason) == "", "approval.reason is blank"},
		{r.FinishedAt <= 0, "finishedAt is not a unix time"},
	}
	for _, c := range checks {
		if c.bad {
			return errors.New(c.msg)
		}
	}
	return nil
}

// shape is the first check a result fails, in the order the predicate is
// read: the commits, the verdict, the configuration, the digests, the
// session, the finish time.
func (r *Attestor) shape() error {
	checks := []struct {
		bad bool
		msg string
	}{
		{!shaRe.MatchString(r.Head), "head is not a 40-hex commit"},
		{!shaRe.MatchString(r.Base), "base is not a 40-hex commit"},
		{!shaRe.MatchString(r.Config.MainSha), "config.mainSha is not a 40-hex commit"},
		{r.Verdict != VerdictApproved && r.Verdict != VerdictChangesRequested && r.Verdict != VerdictIncomplete,
			fmt.Sprintf("verdict %q is not APPROVED, CHANGES_REQUESTED or INCOMPLETE", r.Verdict)},
		{r.Scope != ScopeFull && r.Scope != ScopePartial, fmt.Sprintf("scope %q is not full or partial", r.Scope)},
		{r.Config.Source != SourceDefaultBranch,
			fmt.Sprintf("config.source %q is not default-branch: the reviewer configuration must come from the default branch", r.Config.Source)},
		{!digestRe.MatchString(r.Config.PromptDigest) || !digestRe.MatchString(r.Config.RubricDigest),
			"config.promptDigest and config.rubricDigest must be sha256 hex"},
		{r.Config.Model == "", "config.model is empty"},
		{!digestRe.MatchString(r.TranscriptDigest) || !digestRe.MatchString(r.FindingsDigest),
			"transcriptDigest and findingsDigest must be sha256 hex"},
		{r.Reviewer.Account == "" || r.Reviewer.Session == "", "reviewer.account and reviewer.session are required"},
		{r.Verdict == VerdictApproved && r.Scope != ScopeFull,
			"an APPROVED verdict over a partial scope is not a review result the runner produces"},
		{r.FinishedAt <= 0, "finishedAt is not a unix time"},
	}
	for _, c := range checks {
		if c.bad {
			return errors.New(c.msg)
		}
	}
	return nil
}

// Export: the review is its own statement, so a policy external matches it
// by predicate type and binds it by its commit subject.
func (a *Attestor) Export() bool { return true }

// HeadSubject is the one subject name: the predicate type, then
// /commithash:<head>, the commitSubject prefix a policy external declares.
func HeadSubject(head string) string { return Type + "/commithash:" + head }

// Subjects is the reviewed head alone, sha1=<head> (a git object id is its
// own digest). Base and main are in the predicate, never subjects: a sha1
// subject naming another commit would let a digest search find this review
// as evidence about that commit.
func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	if a.Head == "" {
		return map[string]cryptoutil.DigestSet{}
	}
	return map[string]cryptoutil.DigestSet{
		HeadSubject(a.Head): {{Hash: crypto.SHA1, GitOID: false}: a.Head},
	}
}
