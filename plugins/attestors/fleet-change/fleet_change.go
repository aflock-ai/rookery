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

// Package fleetchange is the fleet-change attestor: the signed account of one
// root change `jade fleet` made on one fleet host. The producer writes the
// record to fleet-change.json in the working directory, redacted and capped
// with this package's own Redact and caps; the attestor decodes it strictly
// (an unknown field, a missing required field, a wrong version or an over-cap
// record is a refusal, never a partial predicate) and emits it as the typed
// predicate with three subjects: the host by the SSH host key that answered,
// the action by the digest of its definition, and the run by its id, so a
// start and its final pair up.
//
// Design: docs/design/planned/fleet-change-attestation.md (testifysec/judge#16906).
// A change to the predicate's shape bumps Version and Type in the same diff.
package fleetchange

import (
	"crypto"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/invopop/jsonschema"
)

//go:embed detector.yaml
var detectorYAML []byte

const (
	Name    = "fleet-change"
	Type    = "https://aflock.ai/attestations/fleet-change/v0.1"
	RunType = attestation.PostProductRunType

	// Version is repeated inside the predicate so a decoded file says what it is.
	Version = "0.1"
	// RecordFile is what the producer writes and the attestor reads, relative
	// to the working directory.
	RecordFile = "fleet-change.json"

	PhaseStart = "start"
	PhaseFinal = "final"

	// ResultAbandoned is the final `jade fleet reconcile` signs for a start
	// whose run never reported: the change may have run and its outcome is unknown.
	ResultAbandoned = "abandoned"
)

// Caps the attestor enforces (an over-cap record is refused) and the producer
// applies (it truncates). Rationale in the design, section 5.
const (
	// MaxArgvBytes bounds one plan entry's argv after redaction.
	MaxArgvBytes = 16 * 1024
	// OutputHeadBytes and OutputTailBytes bound one step's output excerpt: the
	// head shows what ran, the tail shows how it ended.
	OutputHeadBytes = 8 * 1024
	OutputTailBytes = 8 * 1024
	// MaxOutputText is the excerpt's cap as the attestor checks it: head, tail
	// and the elision marker between them.
	MaxOutputText = OutputHeadBytes + OutputTailBytes + 64
	// MaxSteps bounds plan and steps alike; the largest recorded run has 497.
	MaxSteps = 512
	// MaxDetailBytes bounds the action's own account.
	MaxDetailBytes = 32 * 1024
	// MaxRecordBytes bounds the whole record file.
	MaxRecordBytes = 256 * 1024
)

// Predicate is the signed payload, v0.1.
type Predicate struct {
	Version string `json:"version"`
	RunID   string `json:"run_id"`
	// Phase is start (the plan, before the host is touched) or final.
	Phase string `json:"phase"`
	// StartGitoid names the start envelope a final closes; empty on a start.
	StartGitoid string    `json:"start_gitoid"`
	Host        Host      `json:"host"`
	Action      ActionRef `json:"action"`
	Operator    Operator  `json:"operator"`
	// Plan is every step the run was going to send, redacted and capped;
	// Steps refer to it by argv_sha256 and never repeat the argv.
	Plan      []PlanStep `json:"plan"`
	Steps     []Step     `json:"steps"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
	// Result keeps jade fleet's words: applied, rolled-back, already, ran,
	// probe-failed, precondition-failed, command-failed, postcheck-failed,
	// starting (on a start), abandoned (a reconciled final).
	Result string `json:"result"`
	// Detail is the action's own account of the run, under MaxDetailBytes.
	Detail          json.RawMessage `json:"detail,omitempty"`
	DetailTruncated bool            `json:"detail_truncated,omitempty"`
}

// Host is the machine the run addressed and the key that answered.
type Host struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
	// SSHHostKey is the SHA256 fingerprint (ssh-keygen -l form, "SHA256:<base64>")
	// of the host public key the run's own connection verified. It is the
	// digest of the fleet-host subject. Empty only for a local run (Addr "").
	SSHHostKey   string `json:"ssh_host_key"`
	NodeSPIFFEID string `json:"node_spiffe_id"`
}

// ActionRef names the action and binds its definition.
type ActionRef struct {
	Name     string `json:"name"`
	Rollback bool   `json:"rollback"`
	// TableDigest is the sha256 of the whole inventory and action table the
	// producer was built with; DefinitionSHA256 is the sha256 of this action's
	// canonical JSON entry alone, the digest of the fleet-action subject.
	TableDigest      string `json:"table_digest"`
	DefinitionSHA256 string `json:"definition_sha256"`
}

// Operator is who ran it and from where.
type Operator struct {
	User         string `json:"user"`
	Machine      string `json:"machine"`
	AgentSession bool   `json:"agent_session"`
}

// PlanStep is one planned command. Argv is redacted and capped; ArgvSHA256
// is over the raw argv (elements joined by NUL), so the local audit still
// matches; ArgvBytes is the raw argv's length as text.
type PlanStep struct {
	Phase         string   `json:"phase"`
	Argv          []string `json:"argv"`
	ArgvSHA256    string   `json:"argv_sha256"`
	ArgvBytes     int      `json:"argv_bytes"`
	ArgvTruncated bool     `json:"argv_truncated"`
	Redactions    int      `json:"redactions"`
}

// Step is one command that ran and what it returned.
type Step struct {
	Phase      string    `json:"phase"`
	ArgvSHA256 string    `json:"argv_sha256"`
	StartedAt  time.Time `json:"started_at"`
	EndedAt    time.Time `json:"ended_at"`
	// Exit is the step's status; -1 is "no status came back".
	Exit   int    `json:"exit"`
	Output Output `json:"output"`
}

// Output is a step's combined stdout and stderr: the hash of the raw bytes
// and a redacted, capped excerpt.
type Output struct {
	SHA256     string `json:"sha256"`
	Bytes      int    `json:"bytes"`
	Text       string `json:"text"`
	Truncated  bool   `json:"truncated"`
	Redactions int    `json:"redactions"`
}

var (
	_ attestation.Attestor  = &Attestor{}
	_ attestation.Subjecter = &Attestor{}
)

func init() {
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor { return New() })
	detection.Register(Name, detectorYAML)
}

// Attestor reads the record file and signs it as the predicate.
type Attestor struct {
	Predicate
	subjects map[string]cryptoutil.DigestSet
}

func New() *Attestor { return &Attestor{} }

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }

// Schema is the contract a verifier writes policy against: the predicate
// struct itself, so every signed field is in it.
func (a *Attestor) Schema() *jsonschema.Schema { return jsonschema.Reflect(&Predicate{}) }

// Subjects: fleet-host:<name> by the host key, fleet-action:<name> by the
// definition digest, fleet-run:<id> by the sha256 of the id.
func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet { return a.subjects }

// Attest reads RecordFile from the working directory. Any defect in the
// record is an error: the collection then has no fleet-change predicate,
// never a partial one.
func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	path := filepath.Join(ctx.WorkingDir(), RecordFile)
	f, err := os.Open(path) //nolint:gosec // the producer's record in the attestation's own working directory
	if err != nil {
		return fmt.Errorf("fleet-change: %w", err)
	}
	defer func() { _ = f.Close() }()
	// One byte past the cap is enough to refuse; the rest is never read.
	b, err := io.ReadAll(io.LimitReader(f, MaxRecordBytes+1))
	if err != nil {
		return fmt.Errorf("fleet-change: %w", err)
	}
	p, err := Decode(b)
	if err != nil {
		return fmt.Errorf("fleet-change: %s: %w", RecordFile, err)
	}
	subjects, err := SubjectsOf(p)
	if err != nil {
		return fmt.Errorf("fleet-change: %s: %w", RecordFile, err)
	}
	a.Predicate, a.subjects = p, subjects
	return nil
}

// Validate is Decode's check on a decoded predicate.
func Validate(p Predicate) error {
	if p.Version != Version {
		return fmt.Errorf("version %q is not %q", p.Version, Version)
	}
	if !isHex(p.RunID, 16) {
		return fmt.Errorf("run_id %q is not 16 hex digits", p.RunID)
	}
	for _, check := range []func(Predicate) error{validatePhase, validateHost, validateAction, validateOperator, validatePlanAndSteps, validateDetail} {
		if err := check(p); err != nil {
			return err
		}
	}
	return nil
}

func validatePhase(p Predicate) error {
	switch p.Phase {
	case PhaseStart:
		switch {
		case p.StartGitoid != "":
			return errors.New("a start names no start_gitoid")
		case len(p.Steps) != 0:
			return errors.New("a start carries no steps")
		case p.EndedAt != nil:
			return errors.New("a start has no ended_at")
		}
	case PhaseFinal:
		switch {
		case p.StartGitoid == "":
			return errors.New("a final names the start_gitoid it closes")
		case p.EndedAt == nil:
			return errors.New("a final has an ended_at")
		case p.EndedAt.Before(p.StartedAt):
			return errors.New("ended_at is before started_at")
		}
	default:
		return fmt.Errorf("phase %q is not start or final", p.Phase)
	}
	if p.StartedAt.IsZero() {
		return errors.New("started_at is zero")
	}
	if p.Result == "" {
		return errors.New("result is empty")
	}
	return nil
}

func validateHost(p Predicate) error {
	if p.Host.Name == "" {
		return errors.New("host.name is empty")
	}
	if p.Host.SSHHostKey == "" {
		if p.Host.Addr != "" {
			return errors.New("host.ssh_host_key is empty for a remote host")
		}
		return nil
	}
	_, err := hostKeyDigest(p.Host.SSHHostKey)
	return err
}

func validateAction(p Predicate) error {
	switch {
	case p.Action.Name == "":
		return errors.New("action.name is empty")
	case !isHex(p.Action.TableDigest, 64):
		return errors.New("action.table_digest is not a sha256")
	case !isHex(p.Action.DefinitionSHA256, 64):
		return errors.New("action.definition_sha256 is not a sha256")
	}
	return nil
}

func validateOperator(p Predicate) error {
	if p.Operator.User == "" || p.Operator.Machine == "" {
		return errors.New("operator.user and operator.machine are required")
	}
	return nil
}

func validatePlanAndSteps(p Predicate) error {
	if len(p.Plan) == 0 {
		return errors.New("plan is empty")
	}
	if len(p.Plan) > MaxSteps || len(p.Steps) > MaxSteps {
		return fmt.Errorf("plan or steps over the %d cap", MaxSteps)
	}
	planned := map[string]bool{}
	for i, s := range p.Plan {
		if err := validatePlanStep(s); err != nil {
			return fmt.Errorf("plan[%d]: %w", i, err)
		}
		planned[s.ArgvSHA256] = true
	}
	for i, s := range p.Steps {
		if err := validateStep(s, planned); err != nil {
			return fmt.Errorf("steps[%d]: %w", i, err)
		}
	}
	return nil
}

func validatePlanStep(s PlanStep) error {
	switch n := argvLen(s.Argv); {
	case s.Phase == "":
		return errors.New("phase is empty")
	case !isHex(s.ArgvSHA256, 64):
		return errors.New("argv_sha256 is not a sha256")
	case n > MaxArgvBytes:
		return fmt.Errorf("argv is %d bytes, over the %d cap", n, MaxArgvBytes)
	case s.ArgvBytes < 0 || s.Redactions < 0:
		return errors.New("negative count")
	}
	return nil
}

func validateStep(s Step, planned map[string]bool) error {
	switch {
	case s.Phase == "":
		return errors.New("phase is empty")
	case !planned[s.ArgvSHA256]:
		return errors.New("argv_sha256 names no plan entry")
	case s.StartedAt.IsZero() || s.EndedAt.Before(s.StartedAt):
		return errors.New("times are not ordered")
	case s.Exit < -1 || s.Exit > 255:
		return fmt.Errorf("exit %d is out of range", s.Exit)
	case !isHex(s.Output.SHA256, 64):
		return errors.New("output.sha256 is not a sha256")
	case len(s.Output.Text) > MaxOutputText:
		return fmt.Errorf("output.text is %d bytes, over the %d cap", len(s.Output.Text), MaxOutputText)
	case s.Output.Bytes < 0 || s.Output.Redactions < 0:
		return errors.New("output has a negative count")
	}
	return nil
}

func validateDetail(p Predicate) error {
	if len(p.Detail) > 0 && !json.Valid(p.Detail) {
		return errors.New("detail is not JSON")
	}
	if n := encodedLen(p.Detail); n > MaxDetailBytes {
		return fmt.Errorf("detail is %d bytes encoded, over the %d cap", n, MaxDetailBytes)
	}
	return nil
}

// encodedLen is the size of detail as the predicate carries it: compacted
// and HTML-escaped, as encoding/json writes a RawMessage. A raw byte count
// is the wrong measure: '<', '>' and '&' are six bytes each on the wire, so
// 6,000 of them pass a raw check and arrive at 36,000.
func encodedLen(detail json.RawMessage) int {
	if len(detail) == 0 {
		return 0
	}
	b, err := json.Marshal(detail)
	if err != nil {
		return len(detail)
	}
	return len(b)
}

// SubjectsOf computes the three subjects of a validated predicate.
func SubjectsOf(p Predicate) (map[string]cryptoutil.DigestSet, error) {
	subjects := map[string]cryptoutil.DigestSet{}
	if p.Host.SSHHostKey != "" {
		d, err := hostKeyDigest(p.Host.SSHHostKey)
		if err != nil {
			return nil, err
		}
		subjects["fleet-host:"+p.Host.Name] = cryptoutil.DigestSet{{Hash: crypto.SHA256}: d}
	}
	subjects["fleet-action:"+p.Action.Name] = cryptoutil.DigestSet{{Hash: crypto.SHA256}: p.Action.DefinitionSHA256}
	run := sha256.Sum256([]byte(p.RunID))
	subjects["fleet-run:"+p.RunID] = cryptoutil.DigestSet{{Hash: crypto.SHA256}: hex.EncodeToString(run[:])}
	return subjects, nil
}

// hostKeyDigest turns an OpenSSH "SHA256:<unpadded base64>" fingerprint,
// which is the sha256 of the marshalled public key, into that digest's hex.
func hostKeyDigest(fp string) (string, error) {
	raw, ok := strings.CutPrefix(fp, "SHA256:")
	if !ok {
		return "", fmt.Errorf("host.ssh_host_key %q is not a SHA256: fingerprint", fp)
	}
	d, err := base64.RawStdEncoding.DecodeString(raw)
	if err != nil || len(d) != sha256.Size {
		return "", fmt.Errorf("host.ssh_host_key %q is not a SHA256: fingerprint", fp)
	}
	return hex.EncodeToString(d), nil
}

// ArgvSHA256 is the digest a plan entry carries: the raw argv's elements
// joined by NUL, so element boundaries are bound.
func ArgvSHA256(argv []string) string {
	s := sha256.Sum256([]byte(strings.Join(argv, "\x00")))
	return hex.EncodeToString(s[:])
}

// ArgvBytes is the argv's length as text, elements joined by one space.
func ArgvBytes(argv []string) int { return argvLen(argv) }

func argvLen(argv []string) int {
	n := 0
	for _, a := range argv {
		n += len(a)
	}
	if len(argv) > 1 {
		n += len(argv) - 1
	}
	return n
}

// CapArgv keeps argv's leading elements up to MaxArgvBytes as text, cutting
// the element that crosses the cap and dropping the rest. truncated says
// whether anything was cut. The elements are measured as the predicate will
// carry them: invalid UTF-8 is replaced first (encoding/json would replace
// it with U+FFFD, three bytes for one, on the way out) and a cut lands on a
// rune boundary, so the decoded argv is never longer than the cap.
func CapArgv(argv []string) (capped []string, truncated bool) {
	valid := make([]string, len(argv))
	for i, a := range argv {
		valid[i] = strings.ToValidUTF8(a, "\uFFFD")
		truncated = truncated || valid[i] != a
	}
	if argvLen(valid) <= MaxArgvBytes {
		return valid, truncated
	}
	used := 0
	for i, a := range valid {
		if i > 0 {
			used++
		}
		room := MaxArgvBytes - used
		if room <= 0 {
			return capped, true
		}
		if len(a) > room {
			return append(capped, cutRunes(a, room)), true
		}
		capped = append(capped, a)
		used += len(a)
	}
	return capped, true
}

// cutRunes is the longest prefix of s within n bytes that ends on a rune
// boundary.
func cutRunes(s string, n int) string {
	if n >= len(s) {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// cutRunesTail is the longest suffix of s within n bytes that starts on a
// rune boundary.
func cutRunesTail(s string, n int) string {
	if n >= len(s) {
		return s
	}
	i := len(s) - n
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}

// Excerpt is the output excerpt: the whole text when it fits, else the first
// OutputHeadBytes and the last OutputTailBytes with an elision marker between.
func Excerpt(text string) (excerpt string, truncated bool) {
	// Output is bytes from a root shell, binary included: measured and cut
	// as the predicate carries it, valid UTF-8, with a cut on a rune boundary.
	valid := strings.ToValidUTF8(text, "\uFFFD")
	if len(valid) <= OutputHeadBytes+OutputTailBytes {
		return valid, valid != text
	}
	head, tail := cutRunes(valid, OutputHeadBytes), cutRunesTail(valid, OutputTailBytes)
	elided := len(valid) - len(head) - len(tail)
	return head + fmt.Sprintf("\n[... %d bytes elided ...]\n", elided) + tail, true
}

// CapDetail keeps detail when it is JSON under MaxDetailBytes, else replaces
// it with a JSON string holding a prefix of its text, cut until the encoded
// string itself fits the cap (escaping expands: '<' is six bytes encoded,
// and a cut inside a UTF-8 sequence encodes as U+FFFD), and says so.
func CapDetail(detail json.RawMessage) (json.RawMessage, bool) {
	if encodedLen(detail) <= MaxDetailBytes {
		return detail, false
	}
	for n := min(len(detail), MaxDetailBytes/2); n > 0; n = n * 3 / 4 {
		if s, err := json.Marshal(string(detail[:n])); err == nil && len(s) <= MaxDetailBytes {
			return s, true
		}
	}
	return json.RawMessage(`""`), true
}

func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
