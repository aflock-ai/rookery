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
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/assurance"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/invopop/jsonschema"
)

//go:embed detector.yaml
var detectorYAML []byte

const (
	Name = "code-review"
	Type = "https://aflock.ai/attestations/code-review/v0.1"
	// TypeV02 is v0.1 plus the change's author set and the reviewer's
	// needs-human flag (judge docs/design/planned/code-review-predicate-v02.md).
	// A result is signed as v0.2 only when it carries them, so a gate bound to
	// v0.1 keeps matching every result that does not. A gate sees one type: while
	// a v0.1 gate is bound, a runner that signs v0.2 must sign the same review as
	// v0.1 too (the result without the two fields), or a later v0.2 rejection
	// would be invisible to that gate beside an earlier v0.1 approval.
	TypeV02 = "https://aflock.ai/attestations/code-review/v0.2"
	// TypeV03 is v0.2 plus the files the runner left out of the reviewed diff
	// (Excluded): generated files a staleness gate re-derives. A result is
	// signed as v0.3 only when it lists one, and the same dual-signing rule as
	// v0.2 holds: while an older gate is bound, the runner signs the review
	// under that gate's type too, without the newer fields.
	TypeV03 = "https://aflock.ai/attestations/code-review/v0.3"
	// v0.3 also carries Lineage, the requester's claim of where the round sits
	// in its change (judge docs/design/planned/change-lineage.md): a result
	// with either excluded or lineage is v0.3. No gate reads lineage.
	// TypeV04 is v0.3 plus the signed residual decisions the reviewer was given
	// (Decisions; judge docs/design/planned/review-residual-decisions.md). The
	// runner signs it BEFORE the statement the bound gate reads, so a review that
	// relied on a decision is never admitted without this record.
	TypeV04 = "https://aflock.ai/attestations/code-review/v0.4"
	// TypeV05 is v0.4 plus the change the reviewed head belongs to (ChangeID,
	// the Change-Id trailer the worker read from the head commit, never the
	// requester's word) and the prior signed review of that change the reviewer
	// was given (Prior; judge docs/design/planned/review-severity-stability.md).
	// A v0.5 result has a second subject, ChangeSubject, so the next review of
	// the change can be held to this one.
	TypeV05 = "https://aflock.ai/attestations/code-review/v0.5"
	// TypeV06 is v0.5 plus DiffDigest, the sha256 of the diff bytes the
	// reviewer's prompt carried (judge docs/design/planned/code-review-diff-digest.md).
	// A result carrying it is signed as v0.6; one without it keeps its older
	// type, so a gate bound to v0.6 reads only reviews that name what they read.
	TypeV06 = "https://aflock.ai/attestations/code-review/v0.6"
	// TypeV07 is v0.6 plus TargetRef, the branch the signer found the review's
	// base and configuration commit on, read from Pushgate's own copy of the
	// repository Repository names, never the requester's word (judge
	// docs/design/planned/code-review-target-ref.md). A result carrying it
	// carries Repository too, with or without a change.
	TypeV07 = "https://aflock.ai/attestations/code-review/v0.7"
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
	// ScopeCarry is a validity review, not a code review: it says a person's
	// approval of an earlier head (CarriedFrom) still holds on this rebased head.
	// It is v0.3 only, and a gate that admits code reviews reads scope full.
	ScopeCarry          = "carry"
	SourceDefaultBranch = "default-branch"
)

// refComponent is one component of a ref: no control, space, ~ ^ : ? * [
// backslash or slash, and no leading dot.
const refComponent = `[^\x00-\x20\x7f~^:?*\[\\/.][^\x00-\x20\x7f~^:?*\[\\/]*`

var (
	_ attestation.Attestor  = &Attestor{}
	_ attestation.Subjecter = &Attestor{}
	_ attestation.Exporter  = &Attestor{}

	shaRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	rdIDRe = regexp.MustCompile(`^RD-[0-9]{4}$`)
	// repositoryRe is a GitHub owner/name in lower case, the one spelling a
	// change subject is keyed by.
	repositoryRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9._-]{1,100}$`)
	digestRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// targetRefRe is a full branch ref whose components check-ref-format
	// allows: none empty, none starting with a dot (workerV07 also refuses
	// "..", "@{", a trailing dot and a component ending in .lock).
	targetRefRe = regexp.MustCompile(`^refs/heads/(` + refComponent + `/)*` + refComponent + `$`)
	// zeroBlob is git's object id for a side that has no file.
	zeroBlob = strings.Repeat("0", 40)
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
	// Resolves is each critical agent review of the head the person answers,
	// with each of its criticals by id (judge
	// docs/design/planned/review-approval-resolves-criticals.md). Absent, the
	// approval answers no critical; present, it answers at least one review.
	Resolves []Resolution `json:"resolves,omitempty"`
	// There is no self-approval field: whether the approver also pushed the head is derived by judge-reviewed-push v12 from
	// the verified signers, never claimed. A predicate that names approval.selfApproved, with either value, is refused at Load
	// as a field the attestor does not know.
}

// Resolution names one agent review by its findingsDigest and the ids C<n> of
// the criticals the person decided, at least one, each once.
type Resolution struct {
	FindingsDigest string   `json:"findingsDigest"`
	Criticals      []string `json:"criticals"`
}

var criticalIDRe = regexp.MustCompile(`^C[1-9][0-9]*$`)

// resolvesShape refuses a resolves list the policy could not read: empty, a
// review named twice, or a resolution with a bad digest or id list.
func resolvesShape(rs []Resolution) error {
	if len(rs) == 0 {
		return errors.New("approval.resolves is empty: omit it, or name each review the approval answers")
	}
	reviews := map[string]bool{}
	for i, r := range rs {
		if !digestRe.MatchString(r.FindingsDigest) {
			return fmt.Errorf("approval.resolves[%d].findingsDigest is not a lowercase sha256", i)
		}
		if reviews[r.FindingsDigest] {
			return fmt.Errorf("approval.resolves names review %s twice", r.FindingsDigest)
		}
		reviews[r.FindingsDigest] = true
		if len(r.Criticals) == 0 {
			return fmt.Errorf("approval.resolves[%d].criticals is empty: name each critical the approval answers", i)
		}
		seen := map[string]bool{}
		for _, id := range r.Criticals {
			if !criticalIDRe.MatchString(id) {
				return fmt.Errorf("approval.resolves[%d].criticals: %q is not an id C<n>", i, id)
			}
			if seen[id] {
				return fmt.Errorf("approval.resolves[%d].criticals names %s twice", i, id)
			}
			seen[id] = true
		}
	}
	return nil
}

// Author is one identity that authored a head of the change, in the form the
// policy engine gives a signer: an agent's SPIFFE URI or a person's email SAN.
// Source says where the runner read it (the requester, a push's evidence);
// Commit is the head it authored, when known.
type Author struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Source string `json:"source"`
	Commit string `json:"commit,omitempty"`
}

const (
	AuthorAgent = "agent"
	AuthorHuman = "human"
)

// NeedsHuman is the reviewer asking for a person, with why. It never refuses a
// push; the lander reads it to require a person's approval of the landing.
type NeedsHuman struct {
	Required bool   `json:"required"`
	Reason   string `json:"reason"`
}

// Excluded is one file the runner left out of the diff the reviewer read, with
// the blob the head holds at Path (zeroBlob when the head deleted it), so the
// claim names the exact bytes that landed unreviewed, not only a path.
type Excluded struct {
	Path string `json:"path"`
	Blob string `json:"blob"`
}

// Decision is one signed residual decision the reviewer was given: the
// record's id and the gitoid of the design sign-off that signs it.
type Decision struct {
	ID     string `json:"id"`
	Gitoid string `json:"gitoid"`
}

// Lineage is where a round sits in its change, as the requester claims it:
// the branch, the change id (a workplan lane), and the previous round's head
// and signed review (the gitoid of its v0.1 statement). The worker checks
// only the shape. It joins unpushed rounds to the pull request they become;
// it is never evidence for admission.
type Lineage struct {
	Branch     string `json:"branch,omitempty"`
	ChangeID   string `json:"changeId,omitempty"`
	PrevHead   string `json:"prevHead,omitempty"`
	PrevReview string `json:"prevReview,omitempty"`
}

var (
	changeIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	// branchRe is a git branch name as check-ref-format allows its characters:
	// no control, space, ~ ^ : ? * [ or backslash; at most 255 bytes.
	branchRe = regexp.MustCompile(`^[^\x00-\x20\x7f~^:?*\[\\]{1,255}$`)
)

// Prior is the earlier signed review of the same change a reviewer was given:
// its head and its findingsDigest (sha256 of the review message), which is
// what a gate matches against that review's own statement.
type Prior struct {
	Head           string `json:"head"`
	FindingsDigest string `json:"findingsDigest"`
}

// CarriedFrom is the approval a carry review is about: the head and base a
// person approved, and the Archivista gitoid of that signed approval.
type CarriedFrom struct {
	Head     string `json:"head"`
	Base     string `json:"base"`
	Approval string `json:"approval"`
}

// Mechanical is the mechanical carry gate's verdict the validator ran beside
// (judge jade/internal/approvalcarry): authoritative, so an APPROVED carry is
// only ever signed over an eligible one.
type Mechanical struct {
	Eligible        bool   `json:"eligible"`
	RuleVersion     string `json:"ruleVersion"`
	RangeDiffDigest string `json:"rangeDiffDigest"`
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
	requiredSigner string
	resultFlag     string
	v02            bool
	v03            bool
	v04            bool
	v05            bool
	v06            bool
	v07            bool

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
	// Authors and NeedsHuman are v0.2's (TypeV02). A worker result carries both
	// or neither; a person's approval may carry Authors, never NeedsHuman.
	Authors    []Author    `json:"authors,omitempty"`
	NeedsHuman *NeedsHuman `json:"needsHuman,omitempty"`
	// Excluded is v0.3's (TypeV03): every file of base..head the reviewer was
	// not shown. Absent means the reviewer read the whole diff; present, it
	// lists at least one file. A person's approval never carries it.
	Excluded []Excluded `json:"excluded,omitempty"`
	// Decisions is v0.4's (TypeV04): the verified residual decisions the
	// reviewer's prompt carried. Absent means none; present, at least one. A
	// person's approval never carries it.
	Decisions []Decision `json:"decisions,omitempty"`
	// ChangeID and Priors are v0.5's (TypeV05). ChangeID is the change the head
	// belongs to, read by the worker from the head commit; Priors are the earlier
	// signed reviews (more than one when sibling reviews raced) of that change
	// the reviewer's prompt carried, each by its head
	// signed review of that change the reviewer's prompt carried, by its head
	// and findingsDigest. Priors needs ChangeID. A person's approval carries
	// neither.
	ChangeID string `json:"changeId,omitempty"`
	// Repository is the repository the change belongs to, "owner/name" in
	// lower case, from the worker's own configuration (never the requester's).
	// It comes with ChangeID and keys the change subject with it, so a
	// Change-Id copied into another repository names a different change.
	Repository string  `json:"repository,omitempty"`
	Priors     []Prior `json:"priors,omitempty"`
	// Findings is v0.5's too: the review message itself, whose sha256 is
	// FindingsDigest, at most MaxFindingsBytes. It lets the next review of the
	// change be handed this one as its prior from the signed record alone.
	Findings string `json:"findings,omitempty"`
	// DiffDigest is v0.6's (TypeV06): the lowercase sha256 hex of exactly the
	// diff bytes the reviewer's prompt carried (the kept prefix when scope is
	// partial, the diff without excluded files when excluded is set). A carry
	// signs interdiffDigest instead, and a person's approval carries neither.
	DiffDigest string `json:"diffDigest,omitempty"`
	// TargetRef is v0.7's (TypeV07): the full ref of the branch of Repository
	// that held both base and config.mainSha when the review was signed, as
	// the signer read that branch from Pushgate. It needs Repository and
	// DiffDigest; a carry and a person's approval never carry it.
	TargetRef string `json:"targetRef,omitempty"`
	// Lineage is v0.3's too: the requester's claim, shape-checked only. A
	// person's approval never carries it.
	Lineage *Lineage `json:"lineage,omitempty"`
	// CarriedFrom, InterdiffDigest and Mechanical are v0.3's carry (scope
	// carry): which approval the review is about, the sha256 of the interdiff
	// the validator read, and the mechanical gate's verdict. All or none.
	CarriedFrom     *CarriedFrom `json:"carriedFrom,omitempty"`
	InterdiffDigest string       `json:"interdiffDigest,omitempty"`
	Mechanical      *Mechanical  `json:"mechanical,omitempty"`
	// TimeVerified is FinishedAt as RFC 3339: the signed time a gate orders
	// attestations for one head by (the newest decides; attestation/policy
	// external_latest.go reads predicate.timeVerified). It is derived from
	// the runner's result, so the field cannot disagree with finishedAt.
	TimeVerified string `json:"timeVerified"`
}

type Option func(*Attestor)

// WithV02 lets a result carry v0.2's fields and be signed as TypeV02. Off by
// default: a v0.2 statement is invisible to a gate bound to v0.1, so a later
// v0.2 rejection could not override an earlier v0.1 approval there. Turn it on
// only where the runner also signs the same review as v0.1, or once no v0.1
// gate is bound (code-review-predicate-v02.md, rollout).
func WithV02() Option { return func(a *Attestor) { a.v02 = true } }

// WithV03 lets a result carry v0.3's excluded list and be signed as TypeV03.
// Off by default for the reason WithV02 is: a v0.3 statement is invisible to a
// gate bound to an older type.
func WithV03() Option { return func(a *Attestor) { a.v03 = true } }

// WithV04 lets a result carry v0.4's decisions and be signed as TypeV04.
func WithV04() Option { return func(a *Attestor) { a.v04 = true } }

// emptySHA256 is sha256 of no bytes: the findingsDigest of an empty message.
const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// MaxFindingsBytes bounds a v0.5 result's findings, the review message.
const MaxFindingsBytes = 256 << 10

// WithV05 lets a result carry v0.5's change and priors, and signs every result
// but a carry, a person's approval too, as TypeV05.
func WithV05() Option { return func(a *Attestor) { a.v05 = true } }

// WithV06 lets a result carry v0.6's diffDigest and signs one that does as
// TypeV06. Every older field still needs its own switch.
func WithV06() Option { return func(a *Attestor) { a.v06 = true } }

// WithV07 lets a result carry v0.7's targetRef and signs one that does as
// TypeV07. Every older field still needs its own switch.
func WithV07() Option { return func(a *Attestor) { a.v07 = true } }

// WithResult names the runner's result JSON.
func WithResult(path string) Option { return func(a *Attestor) { a.resultFlag = path } }

// WithRequiredSigner binds a second approval export to the first certificate's email.
func WithRequiredSigner(email string) Option { return func(a *Attestor) { a.requiredSigner = email } }

// CheckExportSigners runs before the workflow releases a signed envelope to storage.
// The browser login hint alone cannot constrain the account a person picks.
func (a *Attestor) CheckExportSigners(certs [][]byte) error {
	if a.requiredSigner == "" {
		return nil
	}
	if a.Approval == nil || len(certs) != 1 {
		return errors.New("expected one human approval signature")
	}
	block, _ := pem.Decode(certs[0])
	if block == nil {
		return errors.New("approval signature has no certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	if len(leaf.EmailAddresses) != 1 || leaf.EmailAddresses[0] != a.requiredSigner {
		return errors.New("different signing identities for human approvals")
	}
	level, _ := assurance.Level(leaf.Extensions)
	if level != "aal2" && level != "aal3" {
		return errors.New("approval signer is not aal2 or above")
	}
	return nil
}

func New(opts ...Option) *Attestor {
	a := &Attestor{}
	for _, o := range opts {
		o(a)
	}
	return a
}

func init() {
	detection.Register(Name, detectorYAML)
	defer attestation.RegisterLegacyAlias(TypeV02, Type)
	defer attestation.RegisterLegacyAlias(TypeV03, Type)
	defer attestation.RegisterLegacyAlias(TypeV04, Type)
	defer attestation.RegisterLegacyAlias(TypeV05, Type)
	defer attestation.RegisterLegacyAlias(TypeV06, Type)
	defer attestation.RegisterLegacyAlias(TypeV07, Type)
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
		registry.StringConfigOption("require-signer", "Refuse to export an approval unless this email signed at aal2 or above.", "", func(a attestation.Attestor, val string) (attestation.Attestor, error) {
			att, ok := a.(*Attestor)
			if !ok {
				return a, fmt.Errorf("invalid attestor type: %T", a)
			}
			WithRequiredSigner(val)(att)
			return att, nil
		}),
		versionSwitch("v02", "Allow a result carrying predicate v0.2's authors and needsHuman, signed as "+TypeV02+". Only where the runner also signs the review as v0.1, or no v0.1 gate is bound.", func(a *Attestor, on bool) { a.v02 = on }),
		versionSwitch("v03", "Allow a result carrying predicate v0.3's excluded list, signed as "+TypeV03+". Only where the runner also signs the review under the bound gate's type.", func(a *Attestor, on bool) { a.v03 = on }),
		versionSwitch("v04", "Allow a result carrying predicate v0.4's decisions, signed as "+TypeV04+". The runner signs it before the statement the bound gate reads.", func(a *Attestor, on bool) { a.v04 = on }),
		versionSwitch("v05", "Allow a result carrying predicate v0.5's changeId and priors, and sign every result but a carry as "+TypeV05+"; one that names its change has a second subject naming it.", func(a *Attestor, on bool) { a.v05 = on }),
		versionSwitch("v06", "Allow a result carrying predicate v0.6's diffDigest and sign it as "+TypeV06+". The runner signs it as one more copy beside the statement the bound gate reads.", func(a *Attestor, on bool) { a.v06 = on }),
		versionSwitch("v07", "Allow a result carrying predicate v0.7's targetRef and sign it as "+TypeV07+". The signer adds it, from Pushgate's copy of the branch, as one more copy beside the statement the bound gate reads.", func(a *Attestor, on bool) { a.v07 = on }),
	)
}

// versionSwitch is the --attestor-code-review-<name> flag that lets a result
// carry one predicate version's fields.
func versionSwitch(name, help string, set func(*Attestor, bool)) registry.Configurer {
	return registry.BoolConfigOption(name, help, false,
		func(a attestation.Attestor, val bool) (attestation.Attestor, error) {
			att, ok := a.(*Attestor)
			if !ok {
				return a, fmt.Errorf("invalid attestor type: %T", a)
			}
			set(att, val)
			return att, nil
		})
}

func (a *Attestor) Name() string { return Name }

// Type is v0.7 for a result that carries targetRef, v0.6 for one that carries diffDigest, v0.5 for one that names its change, v0.4 for one that carries decisions, v0.3 for one that lists
// excluded files, v0.2 for one that carries v0.2's fields, v0.1 otherwise.
func (a *Attestor) Type() string { return a.signedAs() }

func (a *Attestor) signedAs() string {
	if typ := a.namesItsBytes(); typ != "" {
		return typ
	}
	// Under v0.5 every result but a carry is v0.5, a person's approval too, so
	// a gate bound to v0.5 reads a review that names no change and every
	// approval. The runner signs older copies for older gates.
	if a.v05 && a.Scope != ScopeCarry {
		return TypeV05
	}
	if a.ChangeID != "" || a.Repository != "" || a.Priors != nil || a.Findings != "" {
		return TypeV05
	}
	if a.Decisions != nil {
		return TypeV04
	}
	if a.Excluded != nil || a.Lineage != nil || a.CarriedFrom != nil || a.Scope == ScopeCarry {
		return TypeV03
	}
	if a.Authors != nil || a.NeedsHuman != nil {
		return TypeV02
	}
	return Type
}

// namesItsBytes is v0.7 for a result that names its target, v0.6 for one
// that names only the diff it read, "" for one that names neither.
func (a *Attestor) namesItsBytes() string {
	switch {
	case a.TargetRef != "":
		return TypeV07
	case a.DiffDigest != "":
		return TypeV06
	}
	return ""
}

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
	if err := a.workerV02(raw, &r); err != nil {
		return err
	}
	if err := a.workerV03(raw, &r); err != nil {
		return err
	}
	if err := a.workerV04(raw, &r); err != nil {
		return err
	}
	if err := a.workerV05(raw, &r); err != nil {
		return err
	}
	if err := a.workerV06(raw, &r); err != nil {
		return err
	}
	if err := a.workerV07(raw, &r); err != nil {
		return err
	}
	if err := a.workerCarry(raw, &r); err != nil {
		return err
	}
	r.TimeVerified = time.Unix(r.FinishedAt, 0).UTC().Format(time.RFC3339)
	flag, v02, v03, v04, v05, v06, v07 := a.resultFlag, a.v02, a.v03, a.v04, a.v05, a.v06, a.v07
	r.requiredSigner = a.requiredSigner
	*a = r
	a.resultFlag, a.v02, a.v03, a.v04, a.v05, a.v06, a.v07 = flag, v02, v03, v04, v05, v06, v07
	return nil
}

// approvalFields are the top-level members a person's approval may carry.
var approvalFields = map[string]bool{
	"head": true, "base": true, "verdict": true, "severity": true, "scope": true,
	"changeId": true, "repository": true,
	approvalKey: true, "startedAt": true, "finishedAt": true, "authors": true,
}

// approvalRequiredFields are what a person's approval must state.
var approvalRequiredFields = [][]string{
	{"head"}, {"verdict"}, {"severity"}, {"scope"}, {approvalKey, "kind"}, {approvalKey, "reason"}, {"finishedAt"},
}

// approvalV05 checks the change key and resolutions on a person's approval.
func (a *Attestor) approvalV05(raw []byte, r *Attestor) error {
	if err := nullApprovalMember(raw, "resolves"); err != nil {
		return err
	}
	if err := explicitV05(raw, r); err != nil {
		return err
	}
	if !a.v05 && (r.ChangeID != "" || r.Repository != "") {
		return errors.New("changeId and repository require --attestor-code-review-v05")
	}
	// The gate that reads resolves (judge-reviewed-push v11) searches v0.5
	// only, so an approval that resolves a critical is never signed older.
	if !a.v05 && r.Approval.Resolves != nil {
		return errors.New("approval.resolves is read only from a v0.5 approval; v0.5 is not enabled (--attestor-code-review-v05)")
	}
	return r.v05Change()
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
	if err := a.approvalV05(raw, &r); err != nil {
		return err
	}
	if err := r.approvalShape(); err != nil {
		return err
	}
	if err := nullFields(raw, "authors"); err != nil {
		return err
	}
	if !a.v02 && r.Authors != nil {
		return errors.New("authors is a v0.2 field; v0.2 is not enabled (--attestor-code-review-v02)")
	}
	if err := r.v02Shape(); err != nil {
		return err
	}
	r.TimeVerified = time.Unix(r.FinishedAt, 0).UTC().Format(time.RFC3339)
	flag, v02, v03, v04, v05, v06, v07 := a.resultFlag, a.v02, a.v03, a.v04, a.v05, a.v06, a.v07
	r.requiredSigner = a.requiredSigner
	*a = r
	a.resultFlag, a.v02, a.v03, a.v04, a.v05, a.v06, a.v07 = flag, v02, v03, v04, v05, v06, v07
	return nil
}

// requireBool refuses a result whose member obj.key is not a JSON true or false.
func requireBool(raw []byte, obj, key string) error {
	var outer map[string]json.RawMessage
	if err := json.Unmarshal(raw, &outer); err != nil {
		return fmt.Errorf("result is not an object: %w", err)
	}
	var inner map[string]json.RawMessage
	if err := json.Unmarshal(outer[obj], &inner); err != nil || inner == nil {
		return fmt.Errorf("%s is not an object", obj)
	}
	switch string(bytes.TrimSpace(inner[key])) {
	case "true", "false":
		return nil
	}
	return fmt.Errorf("%s.%s must be true or false, stated", obj, key)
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
		{r.Scope == ScopeCarry, "an approval's scope may not be carry: a person approves a head, a validity review carries it"},
		{r.FinishedAt <= 0, "finishedAt is not a unix time"},
	}
	for _, c := range checks {
		if c.bad {
			return errors.New(c.msg)
		}
	}
	if r.Approval.Resolves != nil {
		return resolvesShape(r.Approval.Resolves)
	}
	return nil
}

// nullApprovalMember refuses approval.<key> given as null: it would decode as
// absent, an approval that answers nothing, when its signer wrote something.
func nullApprovalMember(raw []byte, key string) error {
	var outer map[string]json.RawMessage
	if err := json.Unmarshal(raw, &outer); err != nil {
		return fmt.Errorf("result is not an object: %w", err)
	}
	// An approval that is not an object leaves inner nil, so no member is
	// found here; approvalShape refuses it.
	var inner map[string]json.RawMessage
	_ = json.Unmarshal(outer[approvalKey], &inner)
	// Go's decoder matches member names case-insensitively, so a second
	// spelling ("Resolves": null after "resolves": {...}) would overwrite the
	// one this check reads.
	for k := range inner {
		if k != key && strings.EqualFold(k, key) {
			return fmt.Errorf("approval carries %q beside %q: one spelling only", k, key)
		}
	}
	if v, ok := inner[key]; ok && bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
		return fmt.Errorf("approval.%s is null: omit it, or name what it resolves", key)
	}
	// The same holds inside each resolution: "Criticals" after "criticals"
	// would replace the list its signer wrote first.
	var entries []map[string]json.RawMessage
	_ = json.Unmarshal(inner[key], &entries)
	for i, e := range entries {
		for k := range e {
			for _, member := range []string{"findingsDigest", "criticals"} {
				if k != member && strings.EqualFold(k, member) {
					return fmt.Errorf("approval.%s[%d] carries %q beside %q: one spelling only", key, i, k, member)
				}
			}
		}
	}
	return nil
}

// nullFields refuses a v0.2 member given as null: it would decode as absent
// and select v0.1.
func nullFields(raw []byte, keys ...string) error {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return fmt.Errorf("result is not an object: %w", err)
	}
	for _, k := range keys {
		if v, ok := probe[k]; ok && bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return fmt.Errorf("%s is null: omit it for a v0.1 result", k)
		}
	}
	return nil
}

// workerV02 is a worker result's v0.2 checks: no null fields, v0.2 enabled when
// they are present, both or neither, a stated needsHuman.required, and the shape.
func (a *Attestor) workerV02(raw []byte, r *Attestor) error {
	if err := nullFields(raw, "authors", "needsHuman"); err != nil {
		return err
	}
	if !a.v02 && (r.Authors != nil || r.NeedsHuman != nil) {
		return errors.New("authors and needsHuman are v0.2 fields; v0.2 is not enabled (--attestor-code-review-v02)")
	}
	if (r.Authors == nil) != (r.NeedsHuman == nil) {
		return errors.New("authors and needsHuman come together: a v0.2 result carries both, a v0.1 result neither")
	}
	if r.NeedsHuman != nil {
		// An absent or null required would decode as false: a decision nobody made.
		if err := requireBool(raw, "needsHuman", "required"); err != nil {
			return err
		}
	}
	return r.v02Shape()
}

// workerV03 is a worker result's v0.3 check: an excluded list or lineage given
// as null would decode as absent and select an older type, v0.3 must be
// enabled, and the list must name at least one file, each once, by a clean
// repository path and the 40-hex blob the head holds there.
func (a *Attestor) workerV03(raw []byte, r *Attestor) error {
	if err := nullFields(raw, "excluded", "lineage"); err != nil {
		return err
	}
	if r.Lineage != nil {
		if !a.v03 {
			return errors.New("lineage is a v0.3 field; v0.3 is not enabled (--attestor-code-review-v03)")
		}
		if err := r.Lineage.shape(); err != nil {
			return err
		}
	}
	if r.Excluded == nil {
		return nil
	}
	if !a.v03 {
		return errors.New("excluded is a v0.3 field; v0.3 is not enabled (--attestor-code-review-v03)")
	}
	if len(r.Excluded) == 0 {
		return errors.New("excluded is empty: omit it when the reviewer read the whole diff")
	}
	seen := make(map[string]bool, len(r.Excluded))
	for i, e := range r.Excluded {
		if !cleanRepoPath(e.Path) {
			return fmt.Errorf("excluded[%d].path %q is not a clean path inside the repository", i, e.Path)
		}
		if seen[e.Path] {
			return fmt.Errorf("excluded[%d].path %q is listed twice", i, e.Path)
		}
		seen[e.Path] = true
		if !shaRe.MatchString(e.Blob) {
			return fmt.Errorf("excluded[%d].blob is not a 40-hex object id (%s for a file the head deleted)", i, zeroBlob)
		}
	}
	return nil
}

// workerV04 is a worker result's v0.4 check: a decisions list given as null
// would decode as absent and select an older type, v0.4 must be enabled, and
// the list names at least one decision, each id and gitoid once.
func (a *Attestor) workerV04(raw []byte, r *Attestor) error {
	if err := nullFields(raw, "decisions"); err != nil {
		return err
	}
	if r.Decisions == nil {
		return nil
	}
	if !a.v04 {
		return errors.New("decisions is a v0.4 field; v0.4 is not enabled (--attestor-code-review-v04)")
	}
	if len(r.Decisions) == 0 {
		return errors.New("decisions is empty: omit it when the reviewer was given none")
	}
	if r.Scope == ScopeCarry {
		return errors.New("decisions is not for scope carry: a carry review is signed only as v0.3")
	}
	seen := map[string]bool{}
	for i, d := range r.Decisions {
		switch {
		case !rdIDRe.MatchString(d.ID):
			return fmt.Errorf("decisions[%d].id %q is not RD-NNNN", i, d.ID)
		case !digestRe.MatchString(d.Gitoid):
			return fmt.Errorf("decisions[%d].gitoid is not a 64-hex gitoid", i)
		case seen["id:"+d.ID] || seen["g:"+d.Gitoid]:
			return fmt.Errorf("decisions[%d] is listed twice", i)
		}
		seen["id:"+d.ID], seen["g:"+d.Gitoid] = true, true
	}
	return nil
}

// workerV05 is a worker result's v0.5 check: a change or prior given as null
// would decode as absent and select an older type, v0.5 must be enabled, the
// change is a v4 UUID, a prior needs the change and names a head by its 40-hex
// commit (this head too: a rerun is held to the earlier review of the same
// head) and a 64-hex findings digest, and a carry review is not v0.5.
func (a *Attestor) workerV05(raw []byte, r *Attestor) error {
	if err := explicitV05(raw, r); err != nil {
		return err
	}
	if r.ChangeID == "" && r.Repository == "" && r.Priors == nil && r.Findings == "" {
		return nil
	}
	if !a.v05 {
		return errors.New("changeId, repository, priors and findings are v0.5 fields; v0.5 is not enabled (--attestor-code-review-v05)")
	}
	if r.Scope == ScopeCarry {
		return errors.New("changeId and priors are not for scope carry: a carry review is signed only as v0.3")
	}
	if err := r.v05Findings(); err != nil {
		return err
	}
	if err := r.v05Change(); err != nil {
		return err
	}
	return r.v05Priors()
}

// workerV06 is a worker result's v0.6 check: diffDigest given as null or empty
// would decode as absent and select an older type, v0.6 must be enabled, the
// digest is lowercase sha256 hex, and a carry never carries it.
func (a *Attestor) workerV06(raw []byte, r *Attestor) error {
	if err := nullFields(raw, "diffDigest"); err != nil {
		return err
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return fmt.Errorf("result is not an object: %w", err)
	}
	// The decoded value decides too: encoding/json fills DiffDigest from any
	// casing of the key, and a filled DiffDigest selects v0.6.
	if _, ok := probe["diffDigest"]; !ok && r.DiffDigest == "" {
		return nil
	}
	if !a.v06 {
		return errors.New("diffDigest is a v0.6 field; v0.6 is not enabled (--attestor-code-review-v06)")
	}
	if !digestRe.MatchString(r.DiffDigest) {
		return errors.New("diffDigest must be sha256 hex")
	}
	if r.Scope == ScopeCarry {
		return errors.New("diffDigest is not for scope carry: a carry signs interdiffDigest")
	}
	return nil
}

// workerV07 is a worker result's v0.7 check: targetRef given as null or empty
// would decode as absent and select an older type, v0.7 must be enabled, the
// ref is a full branch ref, it names a branch of Repository over the bytes
// DiffDigest names, and a carry never carries it.
func (a *Attestor) workerV07(raw []byte, r *Attestor) error {
	if err := nullFields(raw, "targetRef"); err != nil {
		return err
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return fmt.Errorf("result is not an object: %w", err)
	}
	if !hasKeyFold(probe, "targetRef") && r.TargetRef == "" {
		return nil
	}
	switch {
	case !a.v07:
		return errors.New("targetRef is a v0.7 field; v0.7 is not enabled (--attestor-code-review-v07)")
	case !branchRef(r.TargetRef):
		return errors.New("targetRef must be a full branch ref, refs/heads/<branch>")
	case r.Repository == "":
		return errors.New("targetRef needs repository: a branch is a branch of one repository")
	case r.DiffDigest == "":
		return errors.New("targetRef needs diffDigest: v0.7 is v0.6 plus the target")
	case r.Scope == ScopeCarry:
		return errors.New("targetRef is not for scope carry: a carry review is signed only as v0.3")
	}
	return nil
}

// hasKeyFold reports whether m has key in any casing: encoding/json fills a
// field from any casing of its key, so an empty "TARGETREF" is the field too.
func hasKeyFold(m map[string]json.RawMessage, key string) bool {
	for k := range m {
		if strings.EqualFold(k, key) {
			return true
		}
	}
	return false
}

// branchRef reports whether ref is a full branch ref check-ref-format admits:
// targetRefRe's components, no "..", "@{", trailing dot or .lock component.
func branchRef(ref string) bool {
	return targetRefRe.MatchString(ref) && !strings.Contains(ref, "..") && !strings.Contains(ref, "@{") &&
		!strings.HasSuffix(ref, ".") && !strings.HasSuffix(ref, ".lock") && !strings.Contains(ref, ".lock/")
}

// explicitV05 refuses a v0.5 member given as null or as an empty string: either
// would decode as absent and select an older type.
func explicitV05(raw []byte, r *Attestor) error {
	if err := nullFields(raw, "changeId", "repository", "priors", "findings"); err != nil {
		return err
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return fmt.Errorf("result is not an object: %w", err)
	}
	for _, f := range []struct {
		key, val, msg string
	}{
		{"changeId", r.ChangeID, "changeId is empty: omit it when the head carries no Change-Id"},
		{"repository", r.Repository, "repository is empty: omit it with changeId"},
		{"findings", r.Findings, "findings is empty: omit it when the review wrote no message"},
	} {
		if _, ok := probe[f.key]; ok && f.val == "" {
			return errors.New(f.msg)
		}
	}
	return nil
}

// v05Findings holds findings to findingsDigest and its cap.
func (a *Attestor) v05Findings() error {
	if a.Findings == "" {
		return nil
	}
	if len(a.Findings) > MaxFindingsBytes {
		return fmt.Errorf("findings is over %d bytes", MaxFindingsBytes)
	}
	if sum := sha256.Sum256([]byte(a.Findings)); hex.EncodeToString(sum[:]) != a.FindingsDigest {
		return errors.New("findings does not hash to findingsDigest")
	}
	return nil
}

// v05Change checks the change: a lowercase v4 UUID with its repository, and a
// worker review that names its change carries its findings. Only an empty message
// (findingsDigest is sha256 of nothing) has nothing to carry.
func (a *Attestor) v05Change() error {
	switch {
	case a.ChangeID != "" && !changeIDRe.MatchString(a.ChangeID):
		return errors.New("changeId is not a v4 UUID in lower case")
	case a.Approval == nil && a.ChangeID != "" && a.Findings == "" && a.FindingsDigest != emptySHA256:
		return errors.New("a review that names its change carries its findings")
	case a.ChangeID != "" && a.Repository == "", a.ChangeID == "" && a.Repository != "" && a.TargetRef == "":
		return errors.New("changeId and repository come together: the change is keyed by both (only v0.7's targetRef names repository alone)")
	case a.Repository != "" && !repositoryRe.MatchString(a.Repository):
		return errors.New("repository is not owner/name in lower case")
	}
	return nil
}

// v05Priors checks the priors: they need the change, are listed at least once
// each, and name a head by its 40-hex commit (this head too: a rerun is held
// to the earlier review of the same head) and a 64-hex findings digest.
func (a *Attestor) v05Priors() error {
	if a.Priors == nil {
		return nil
	}
	switch {
	case a.ChangeID == "":
		return errors.New("priors needs changeId: a prior is a review of the same change")
	case len(a.Priors) == 0:
		return errors.New("priors is empty: omit it when the reviewer was given none")
	}
	seen := map[Prior]bool{}
	for i, p := range a.Priors {
		switch {
		case !shaRe.MatchString(p.Head):
			return fmt.Errorf("priors[%d].head is not a 40-hex commit", i)
		case !digestRe.MatchString(p.FindingsDigest):
			return fmt.Errorf("priors[%d].findingsDigest is not a 64-hex sha256", i)
		case seen[p]:
			return fmt.Errorf("priors[%d] is listed twice", i)
		}
		seen[p] = true
	}
	return nil
}

// shape refuses a lineage that names nothing or names it malformed. A previous
// review without its head could not be checked against the chain.
func (l *Lineage) shape() error {
	checks := []struct {
		bad bool
		msg string
	}{
		{*l == Lineage{}, "lineage is empty: omit it when the requester sent none"},
		{l.Branch != "" && !branchRe.MatchString(l.Branch), "lineage.branch is not a branch name"},
		{l.ChangeID != "" && !changeIDRe.MatchString(l.ChangeID), "lineage.changeId is not a lowercase v4 UUID"},
		{l.PrevHead != "" && !shaRe.MatchString(l.PrevHead), "lineage.prevHead is not a 40-hex commit"},
		{l.PrevReview != "" && !digestRe.MatchString(l.PrevReview), "lineage.prevReview is not a 64-hex gitoid"},
		{l.PrevReview != "" && l.PrevHead == "", "lineage.prevReview needs lineage.prevHead"},
	}
	for _, c := range checks {
		if c.bad {
			return errors.New(c.msg)
		}
	}
	return nil
}

// workerCarry is a worker result's carry check: scope carry and the three
// carry members come together, only under v0.3, never beside an excluded list
// (the validator reads the whole interdiff), and an APPROVED carry only over an
// eligible mechanical gate.
func (a *Attestor) workerCarry(raw []byte, r *Attestor) error {
	if err := nullFields(raw, "carriedFrom", "mechanical", "interdiffDigest"); err != nil {
		return err
	}
	if r.Scope != ScopeCarry {
		var keys map[string]json.RawMessage
		if err := json.Unmarshal(raw, &keys); err != nil {
			return fmt.Errorf("result is not an object: %w", err)
		}
		_, hasDigest := keys["interdiffDigest"]
		// The key by its exact spelling, or any spelling the decoder matched.
		if r.CarriedFrom != nil || r.Mechanical != nil || hasDigest || r.InterdiffDigest != "" {
			return errors.New("carriedFrom, interdiffDigest and mechanical are only for scope carry")
		}
		return nil
	}
	if !a.v03 {
		return errors.New("scope carry is a v0.3 field; v0.3 is not enabled (--attestor-code-review-v03)")
	}
	return r.carryShape(raw)
}

// carryShape is a scope-carry result's members: which approval, what was read,
// the gate's verdict.
func (r *Attestor) carryShape(raw []byte) error {
	checks := []struct {
		bad bool
		msg string
	}{
		{r.CarriedFrom == nil, "scope carry needs carriedFrom"},
		{r.CarriedFrom != nil && !shaRe.MatchString(r.CarriedFrom.Head), "carriedFrom.head is not a 40-hex commit"},
		{r.CarriedFrom != nil && r.CarriedFrom.Head == r.Head, "carriedFrom.head is the reviewed head: a carry is from an earlier head"},
		{r.CarriedFrom != nil && !shaRe.MatchString(r.CarriedFrom.Base), "carriedFrom.base is not a 40-hex commit"},
		{r.CarriedFrom != nil && !digestRe.MatchString(r.CarriedFrom.Approval), "carriedFrom.approval is not a sha256 gitoid"},
		{!digestRe.MatchString(r.InterdiffDigest), "interdiffDigest must be sha256 hex"},
		{r.Mechanical == nil, "scope carry needs mechanical, the gate's verdict"},
		{len(r.Excluded) > 0, "a carry review reads the whole interdiff: it never lists excluded files"},
	}
	for _, c := range checks {
		if c.bad {
			return errors.New(c.msg)
		}
	}
	return r.carryMechanical(raw)
}

// carryMechanical checks the mechanical gate's verdict a carry was signed over.
func (r *Attestor) carryMechanical(raw []byte) error {
	if err := requireBool(raw, "mechanical", "eligible"); err != nil {
		return err
	}
	switch {
	case strings.TrimSpace(r.Mechanical.RuleVersion) == "":
		return errors.New("mechanical.ruleVersion is empty")
	case !digestRe.MatchString(r.Mechanical.RangeDiffDigest):
		return errors.New("mechanical.rangeDiffDigest must be sha256 hex")
	case r.Verdict == VerdictApproved && !r.Mechanical.Eligible:
		return errors.New("an APPROVED carry over a mechanical gate refused it: the validator may veto the gate, never override it")
	}
	return nil
}

// cleanRepoPath is a path as git names a tracked file: relative, already
// clean, no parent or current element, no control character.
func cleanRepoPath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return false
	}
	for _, el := range strings.Split(p, "/") {
		if el == ".." || el == "." {
			return false
		}
	}
	for _, c := range p {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// v02Shape checks v0.2's fields when present: a non-empty author set of known
// kinds, each naming where it was read, and a needs-human flag that says why.
func (r *Attestor) v02Shape() error {
	if r.Authors != nil && len(r.Authors) == 0 {
		return errors.New("authors is empty: the requester at least authored the head")
	}
	for i, au := range r.Authors {
		switch {
		case au.ID == "":
			return fmt.Errorf("authors[%d].id is empty", i)
		case au.Kind != AuthorAgent && au.Kind != AuthorHuman:
			return fmt.Errorf("authors[%d].kind %q is not agent or human", i, au.Kind)
		case au.Source == "":
			return fmt.Errorf("authors[%d].source is empty", i)
		case au.Commit != "" && !shaRe.MatchString(au.Commit):
			return fmt.Errorf("authors[%d].commit is not a 40-hex commit", i)
		}
	}
	if r.NeedsHuman != nil && r.NeedsHuman.Required && len(strings.TrimSpace(r.NeedsHuman.Reason)) < 10 {
		return errors.New("needsHuman.required needs a reason of at least ten characters")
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
		{r.Scope != ScopeFull && r.Scope != ScopePartial && r.Scope != ScopeCarry, fmt.Sprintf("scope %q is not full, partial or carry", r.Scope)},
		{r.Config.Source != SourceDefaultBranch,
			fmt.Sprintf("config.source %q is not default-branch: the reviewer configuration must come from the default branch", r.Config.Source)},
		{!digestRe.MatchString(r.Config.PromptDigest) || !digestRe.MatchString(r.Config.RubricDigest),
			"config.promptDigest and config.rubricDigest must be sha256 hex"},
		{r.Config.Model == "", "config.model is empty"},
		{!digestRe.MatchString(r.TranscriptDigest) || !digestRe.MatchString(r.FindingsDigest),
			"transcriptDigest and findingsDigest must be sha256 hex"},
		{r.Reviewer.Account == "" || r.Reviewer.Session == "", "reviewer.account and reviewer.session are required"},
		{r.Verdict == VerdictApproved && r.Scope == ScopePartial,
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

// HeadSubject is the one subject name of a v0.1 result: the predicate type,
// then /commithash:<head>, the commitSubject prefix a policy external declares.
func HeadSubject(head string) string { return headSubjectOf(Type, head) }

// headSubjectOf is the subject name under the type the result is signed as.
func headSubjectOf(typ, head string) string { return typ + "/commithash:" + head }

// Subjects is the reviewed head alone, sha1=<head> (a git object id is its
// own digest). Base and main are in the predicate, never subjects: a sha1
// subject naming another commit would let a digest search find this review
// as evidence about that commit.
func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	if a.Head == "" {
		return map[string]cryptoutil.DigestSet{}
	}
	subjects := map[string]cryptoutil.DigestSet{
		headSubjectOf(a.signedAs(), a.Head): {{Hash: crypto.SHA1, GitOID: false}: a.Head},
	}
	if a.ChangeID != "" {
		key := a.Repository + "/" + a.ChangeID
		sum := sha256.Sum256([]byte(key))
		subjects[a.changeSubject()] = cryptoutil.DigestSet{{Hash: crypto.SHA256, GitOID: false}: hex.EncodeToString(sum[:])}
	}
	return subjects
}

// ChangeSubject is a v0.5 result's second subject, with digest sha256 of
// "<repository>/<changeId>": a gate finds every signed review of one change in
// one repository by it. It names a change, never a commit, so a commit digest
// search never matches it.
func ChangeSubject(repository, changeID string) string {
	return changeSubjectOf(TypeV05, repository, changeID)
}

// changeSubject is the result's change subject. From v0.6 on it is named under
// the signed type, as the head subject is, so a v0.5 search by change never
// returns a v0.6 statement.
func (a *Attestor) changeSubject() string {
	if typ := a.signedAs(); typ == TypeV06 || typ == TypeV07 {
		return changeSubjectOf(typ, a.Repository, a.ChangeID)
	}
	return ChangeSubject(a.Repository, a.ChangeID)
}

// changeSubjectOf is the change subject name under a predicate type.
func changeSubjectOf(typ, repository, changeID string) string {
	return typ + "/changeid:" + repository + "/" + changeID
}
