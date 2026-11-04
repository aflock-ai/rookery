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

// Package designsignoff holds the design sign-off predicate and every check
// on it that needs no git repository: the field types, the refusal codes,
// path, choice and conditions validation, and the content-to-digest check.
// The attestor (plugins/attestors/design-signoff) and a verifier import it
// alike, so both read one definition of the predicate.
//
// Design: docs/design/planned/design-signoff-attestation.md (judge);
// refusal names: formal/design-signoff-ux/SPEC.md section 4.
package designsignoff

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/attestation/gitobject"
	"github.com/aflock-ai/rookery/attestation/gitremote"
)

const (
	// Type is the predicate type. Any change to what the predicate carries
	// bumps it and the attestor's Schema() in the same diff.
	Type = "https://testifysec.com/attestations/design-signoff/v0.1"
	// SignerKindHuman is the only signer kind this version records.
	SignerKindHuman = "human"

	// MaxDocBytes is the 1 MiB ceiling on a signed document.
	MaxDocBytes = 1 << 20
	// MaxConditions and MaxConditionText bound the conditions.
	MaxConditions    = 32
	MaxConditionText = 1 << 10
	// maxConditionsFile bounds the read of the conditions file itself.
	maxConditionsFile = 64 << 10

	DecisionApprove               = "approve"
	DecisionApproveWithConditions = "approve-with-conditions"
	DecisionReject                = "reject"
)

// SourceDigest names the commit read; gitCommit is the in-toto
// ResourceDescriptor digest name for a git commit id.
type SourceDigest struct {
	GitCommit string `json:"gitCommit" jsonschema:"pattern=^[0-9a-f]{40}$"`
}

// Source is an in-toto ResourceDescriptor naming the repository and commit.
type Source struct {
	URI    string       `json:"uri"`
	Digest SourceDigest `json:"digest"`
}

// Condition is one condition attached to approve-with-conditions.
type Condition struct {
	ID         string `json:"id" jsonschema:"pattern=^C[1-9][0-9]*$"`
	Text       string `json:"text"`
	Verifiable bool   `json:"verifiable"`
}

// Signer is declared display data. Only the signature's certificate says
// who signed; a verifier compares Email to it.
type Signer struct {
	Name  string `json:"name"`
	Email string `json:"email"`
	Kind  string `json:"kind" jsonschema:"enum=human"`
}

// Predicate is the design-signoff/v0.1 predicate. Every field is signed.
type Predicate struct {
	Source     Source      `json:"source"`
	Path       string      `json:"path"`
	Blob       string      `json:"blob" jsonschema:"pattern=^[0-9a-f]{40}$"`
	DocSHA256  string      `json:"doc_sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	DocBytes   int         `json:"doc_bytes"`
	Content    string      `json:"content"`
	Decision   string      `json:"decision" jsonschema:"enum=approve,enum=approve-with-conditions,enum=reject"`
	Meaning    string      `json:"meaning" jsonschema:"enum=approval,enum=review,enum=responsibility,enum=authorship"`
	Conditions []Condition `json:"conditions"`
	Answers    []Answer    `json:"answers"`
	Signer     Signer      `json:"signer"`
	SignedAt   string      `json:"signedAt" jsonschema:"format=date-time"`
	Supersedes string      `json:"supersedes" jsonschema:"pattern=^([0-9a-f]{64})?$"`
}

// Refusal codes. Every name the journey model gives a refusal is spelled as
// there; the rest are refusals the model does not distinguish.
const (
	CodeNotOneDoc            = "notOneDoc"            // DSO-1
	CodeNotHuman             = "notHuman"             // DSO-2
	CodePathAbsent           = "pathAbsent"           // DSO-3
	CodePathSymlink          = "pathSymlink"          // DSO-4
	CodePathSubmodule        = "pathSubmodule"        // DSO-5
	CodeNoRemote             = "noRemote"             // DSO-6
	CodeDirtyWorkingCopy     = "dirtyWorkingCopy"     // DSO-7
	CodeNotUTF8              = "notUtf8"              // DSO-8
	CodeOverOneMiB           = "overOneMiB"           // DSO-9
	CodeUnknownDecision      = "unknownDecision"      // DSO-10
	CodeUnknownMeaning       = "unknownMeaning"       // DSO-11
	CodeConditionsMissing    = "conditionsMissing"    // DSO-12
	CodeConditionsNotAllowed = "conditionsNotAllowed" // DSO-13
	CodeBadConditionID       = "badConditionId"       // DSO-14
	CodeDuplicateConditionID = "duplicateConditionId" // DSO-15
	CodeEmptyConditionText   = "emptyConditionText"   // DSO-16
	CodeConditionTextTooLong = "conditionTextTooLong" // DSO-17
	CodeTooManyConditions    = "tooManyConditions"    // DSO-18
	CodeEmptySignerEmail     = "emptySignerEmail"     // DSO-19
	CodeBadSupersedes        = "badSupersedes"        // DSO-20
	CodeDigestMismatch       = "digestMismatch"       // DSO-23

	CodeBadPath           = "badPath"
	CodeBadCommit         = "badCommit"
	CodeNotRegularFile    = "notRegularFile"
	CodeBadConditionsFile = "badConditionsFile"
	CodeEmptySignerName   = "emptySignerName"
	CodeBadSignerEmail    = "badSignerEmail"
	CodeObjectMismatch    = "objectMismatch"
	CodeGit               = "gitError"
)

// Refusal is a refused sign-off: a code from the list above and the reason.
type Refusal struct {
	Code string
	Msg  string
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("design-signoff refused (%s): %s", r.Code, r.Msg)
}

// Refuse builds a Refusal.
func Refuse(code, format string, args ...any) error {
	return &Refusal{Code: code, Msg: fmt.Sprintf(format, args...)}
}

// RefusalCode returns err's refusal code, or "" when err is not a Refusal.
func RefusalCode(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	return ""
}

var (
	decisions = map[string]bool{DecisionApprove: true, DecisionApproveWithConditions: true, DecisionReject: true}
	// meanings are the 21 CFR Part 11 §11.50 meanings the design names.
	meanings    = map[string]bool{"approval": true, "review": true, "responsibility": true, "authorship": true}
	conditionID = regexp.MustCompile(`^C[1-9][0-9]*$`)
)

// ValidatePath refuses anything but a clean, repo-relative, forward-slash
// path with no "..", "." or empty component and nothing under .git.
func ValidatePath(p string) error {
	if p == "" || !utf8.ValidString(p) || strings.ContainsAny(p, "\\\x00") || strings.HasPrefix(p, "/") {
		return Refuse(CodeBadPath, "path %q must be a repo-relative path with forward slashes", p)
	}
	for _, part := range strings.Split(p, "/") {
		switch {
		case part == "" || part == "." || part == "..":
			return Refuse(CodeBadPath, "path %q has an empty, '.' or '..' component", p)
		case strings.EqualFold(part, ".git"):
			return Refuse(CodeBadPath, "path %q names a .git directory", p)
		case strings.IndexFunc(part, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0:
			return Refuse(CodeBadPath, "path %q contains a control character", p)
		}
	}
	return nil
}

// ValidateChoices checks the declared decision, meaning, signer and
// supersedes pointer.
func ValidateChoices(decision, meaning, signerName, signerEmail, supersedes string) error {
	switch {
	case !decisions[decision]:
		return Refuse(CodeUnknownDecision, "unknown decision %q (approve, approve-with-conditions, reject)", decision)
	case !meanings[meaning]:
		return Refuse(CodeUnknownMeaning, "unknown meaning %q (approval, review, responsibility, authorship)", meaning)
	case strings.TrimSpace(signerName) == "" || !utf8.ValidString(signerName):
		return Refuse(CodeEmptySignerName, "the signer's printed name is required")
	case signerEmail == "":
		return Refuse(CodeEmptySignerEmail, "the signer's email is required")
	case !plausibleEmail(signerEmail):
		return Refuse(CodeBadSignerEmail, "signer email %q is not an email address", signerEmail)
	case supersedes != "" && !gitobject.IsHex(supersedes, 64):
		return Refuse(CodeBadSupersedes, "supersedes %q is not a gitoid (64 lowercase hex)", supersedes)
	}
	return nil
}

func plausibleEmail(s string) bool {
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool { return r <= 0x20 || r == 0x7f }) < 0
}

// LoadConditions applies the conditions rule: required and non-empty for
// approve-with-conditions, refused with any other decision (DSO-12, DSO-13).
// file is "" when no conditions were given.
func LoadConditions(decision, file string) ([]Condition, error) {
	conditions := []Condition{}
	if file != "" {
		if decision != DecisionApproveWithConditions {
			return nil, Refuse(CodeConditionsNotAllowed, "conditions given with decision %s; only approve-with-conditions carries conditions, so none is silently dropped", decision)
		}
		data, err := readBounded(file, maxConditionsFile)
		if err != nil {
			return nil, Refuse(CodeBadConditionsFile, "%v", err)
		}
		if conditions, err = ParseConditions(data); err != nil {
			return nil, err
		}
	}
	if decision == DecisionApproveWithConditions && len(conditions) == 0 {
		return nil, Refuse(CodeConditionsMissing, "approve-with-conditions needs a non-empty conditions file")
	}
	return conditions, nil
}

func readBounded(file string, limit int64) ([]byte, error) {
	f, err := os.Open(file) //nolint:gosec // G304: the signer names their own conditions file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("conditions file exceeds %d bytes", limit)
	}
	return data, nil
}

// ParseConditions decodes a conditions file strictly: a JSON array of
// objects with exactly id, text and verifiable, nothing after it.
func ParseConditions(data []byte) ([]Condition, error) {
	if !utf8.Valid(data) {
		// encoding/json would silently replace invalid bytes with U+FFFD,
		// signing text the author never wrote.
		return nil, Refuse(CodeBadConditionsFile, "conditions file is not valid UTF-8")
	}
	var raw []struct {
		ID         *string `json:"id"`
		Text       *string `json:"text"`
		Verifiable *bool   `json:"verifiable"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return nil, Refuse(CodeBadConditionsFile, "conditions file is not a JSON array of {id, text, verifiable}: %v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, Refuse(CodeBadConditionsFile, "conditions file has data after the array")
	}
	if raw == nil {
		return nil, Refuse(CodeBadConditionsFile, "conditions file must hold an array, not null")
	}
	if len(raw) > MaxConditions {
		return nil, Refuse(CodeTooManyConditions, "%d conditions exceed the limit of %d", len(raw), MaxConditions)
	}
	seen := map[string]bool{}
	out := make([]Condition, 0, len(raw))
	for i, c := range raw {
		if err := checkCondition(i, c.ID, c.Text, c.Verifiable, seen); err != nil {
			return nil, err
		}
		seen[*c.ID] = true
		out = append(out, Condition{ID: *c.ID, Text: *c.Text, Verifiable: *c.Verifiable})
	}
	return out, nil
}

// checkCondition applies every per-condition rule to condition i, whose
// fields are nil when the file left them out.
func checkCondition(i int, id, text *string, verifiable *bool, seen map[string]bool) error {
	switch {
	case id == nil || text == nil || verifiable == nil:
		return Refuse(CodeBadConditionsFile, "condition %d must set id, text and verifiable", i)
	case strings.ContainsRune(*id, utf8.RuneError) || strings.ContainsRune(*text, utf8.RuneError):
		// encoding/json decodes a lone surrogate escape (\ud800) to U+FFFD,
		// so valid UTF-8 can still decode to text the author never wrote. A
		// literal U+FFFD is refused with it: nothing tells them apart.
		return Refuse(CodeBadConditionsFile, "condition %d holds U+FFFD or a lone surrogate escape, which JSON decoding cannot carry exactly", i)
	case !conditionID.MatchString(*id):
		return Refuse(CodeBadConditionID, "condition %d id %q is not C<n>", i, *id)
	case seen[*id]:
		return Refuse(CodeDuplicateConditionID, "condition id %s repeats", *id)
	case strings.TrimSpace(*text) == "":
		return Refuse(CodeEmptyConditionText, "condition %s has empty text", *id)
	case len(*text) > MaxConditionText:
		return Refuse(CodeConditionTextTooLong, "condition %s text exceeds %d bytes", *id, MaxConditionText)
	}
	return nil
}

// SourceURI records an origin remote under the shared remote grammar
// (credentials stripped or refused) and drops one trailing ".git", so the URI
// matches the design's "git+https://github.com/<owner>/<repo>" form.
func SourceURI(origin string) (string, error) {
	if origin == "" {
		return "", Refuse(CodeNoRemote, "the repository has no origin remote; a sign-off that cannot name its repository binds nothing")
	}
	verdict, recorded, reason := gitremote.Record(origin)
	if !verdict.Recordable() {
		return "", Refuse(CodeNoRemote, "origin remote refused (%s)", reason)
	}
	return "git+" + strings.TrimSuffix(recorded, ".git"), nil
}

// CheckContent is the statement builder's check (DSO-23): content must have
// exactly the sha256, byte count and blob id the predicate names.
func CheckContent(p *Predicate) error {
	sum := sha256.Sum256([]byte(p.Content))
	if hex.EncodeToString(sum[:]) != p.DocSHA256 || len(p.Content) != p.DocBytes || gitobject.ObjectID("blob", []byte(p.Content)) != p.Blob {
		return Refuse(CodeDigestMismatch, "the text about to be signed no longer has the digests shown (sha256 %s, blob %s)", p.DocSHA256, p.Blob)
	}
	return nil
}
