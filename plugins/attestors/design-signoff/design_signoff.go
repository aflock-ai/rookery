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

// Package designsignoff records a person's sign-off on one design document at
// one git commit: the full text, the digests that name those exact bytes, the
// decision and conditions, and the 21 CFR Part 11 §11.50 fields (printed
// name, time, meaning). The predicate and its checks live in
// attestation/designsignoff; the verified git reads in attestation/gitobject.
//
// Design: docs/design/planned/design-signoff-attestation.md (judge).
package designsignoff

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	ds "github.com/aflock-ai/rookery/attestation/designsignoff"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/gitobject"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/invopop/jsonschema"
)

const (
	Name    = "design-signoff"
	Type    = ds.Type
	RunType = attestation.PreMaterialRunType

	// MaxStatementBytes is cilock's default limit on the statement it signs
	// (DefaultMaxAttestationBytes, cilock/internal/options/attestation_size.go).
	// cilock enforces it only when signing, after the human approved, so the
	// attestor checks its own predicate against it before the login opens.
	MaxStatementBytes = 4 << 20
	// CodeStatementTooLarge: the predicate, as encoding/json writes it,
	// exceeds MaxStatementBytes. The journey model does not split this from
	// the raw 1 MiB rule.
	CodeStatementTooLarge = "statementTooLarge"
)

//go:embed detector.yaml
var detectorYAML []byte

var (
	_ attestation.Attestor     = &Attestor{}
	_ attestation.Subjecter    = &Attestor{}
	_ attestation.SigningGuard = &Attestor{}
)

// subjectHashes is fixed, not ctx.Hashes(): the design names exactly these
// two digests for the document subject (section 4.1).
var subjectHashes = []cryptoutil.DigestValue{
	{Hash: crypto.SHA256},
	{Hash: crypto.SHA1, GitOID: true},
}

func option(name, desc, def string, set func(*Attestor, string)) *registry.ConfigOption[attestation.Attestor, string] {
	return registry.StringConfigOption(name, desc, def,
		func(a attestation.Attestor, val string) (attestation.Attestor, error) {
			att, ok := a.(*Attestor)
			if !ok {
				return a, fmt.Errorf("unexpected attestor type: %T is not a design-signoff attestor", a)
			}
			set(att, val)
			return att, nil
		})
}

func init() {
	attestation.RegisterAttestation(Name, Type, RunType,
		func() attestation.Attestor { return New() },
		// An array, not a string: a string option keeps the last of two
		// --path flags silently, and a run naming two docs must be refused.
		registry.StringArrayConfigOption("path", "Repo-relative path of the design document to sign. Required, exactly once.", nil,
			func(a attestation.Attestor, v []string) (attestation.Attestor, error) {
				att, ok := a.(*Attestor)
				if !ok {
					return a, fmt.Errorf("unexpected attestor type: %T is not a design-signoff attestor", a)
				}
				att.cfgPaths = v
				return att, nil
			}),
		option("commit", "Commit to read the document at; resolved to a full SHA once.", "HEAD",
			func(a *Attestor, v string) { a.cfgCommit = v }),
		option("decision", "approve, approve-with-conditions or reject.", ds.DecisionApprove,
			func(a *Attestor, v string) { a.cfgDecision = v }),
		option("meaning", "Meaning of the signature (21 CFR 11.50): approval, review, responsibility or authorship.", "approval",
			func(a *Attestor, v string) { a.cfgMeaning = v }),
		option("conditions", "Path to a JSON array of {id, text, verifiable}; required for approve-with-conditions, refused with any other decision.", "",
			func(a *Attestor, v string) { a.cfgConditions = v }),
		option("answers", "Path to a JSON array of {id, choice, note} answering the doc's D-<n> decisions; approve answers every one (choice defer approves without deciding).", "",
			func(a *Attestor, v string) { a.cfgAnswers = v }),
		option("signer-name", "Printed name of the signer (21 CFR 11.50). Required.", "",
			func(a *Attestor, v string) { a.cfgSignerName = v }),
		option("signer-email", "Email the signer signs in as; a verifier requires it to equal the certificate's email. Required.", "",
			func(a *Attestor, v string) { a.cfgSignerEmail = v }),
		option("supersedes", "Archivista gitoid (64 lowercase hex) of the earlier sign-off of the same path.", "",
			func(a *Attestor, v string) { a.cfgSupersedes = v }),
	)
	detection.Register(Name, detectorYAML)
}

// Attestor signs a ds.Predicate; its exported fields are the predicate.
type Attestor struct {
	ds.Predicate

	cfgPaths                                          []string
	cfgCommit, cfgDecision, cfgMeaning, cfgConditions string
	cfgAnswers                                        string
	cfgSignerName, cfgSignerEmail, cfgSupersedes      string

	subjects map[string]cryptoutil.DigestSet
	// repo and now are seams for tests.
	repo func(dir string) repo
	now  func() time.Time
}

// repo is what Attest asks of the repository; gitobject.CLI implements it.
type repo interface {
	gitobject.Reader
	Toplevel(ctx context.Context) (string, error)
	ResolveCommit(ctx context.Context, rev string) (string, error)
	ConfigValue(ctx context.Context, key string) (string, error)
}

func New() *Attestor {
	return &Attestor{
		Predicate:   ds.Predicate{Conditions: []ds.Condition{}, Answers: []ds.Answer{}},
		cfgCommit:   "HEAD",
		cfgDecision: ds.DecisionApprove,
		cfgMeaning:  "approval",
		now:         time.Now,
		repo:        func(dir string) repo { return gitobject.CLI{Dir: dir} },
	}
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }

// Schema is the predicate's JSON schema: every field required and no
// additional properties, at every level.
func (a *Attestor) Schema() *jsonschema.Schema { return jsonschema.Reflect(&a.Predicate) }

// validateConfig applies every refusal that needs no repository. DSO-2 (the
// human signer) is first, so a run an agent would sign reads nothing.
func (a *Attestor) validateConfig(human bool, workingDir string) ([]ds.Condition, []ds.Answer, error) {
	if !human {
		return nil, nil, ds.Refuse(ds.CodeNotHuman, "a design sign-off is signed only through the --human browser login; "+
			"run cilock attest --human (an enrolled agent or a stored key would sign a statement that says signer.kind human)")
	}
	if len(a.cfgPaths) != 1 {
		return nil, nil, ds.Refuse(ds.CodeNotOneDoc, "--attestor-design-signoff-path must name exactly one document, got %d", len(a.cfgPaths))
	}
	if err := ds.ValidatePath(a.cfgPaths[0]); err != nil {
		return nil, nil, err
	}
	if err := ds.ValidateChoices(a.cfgDecision, a.cfgMeaning, a.cfgSignerName, a.cfgSignerEmail, a.cfgSupersedes); err != nil {
		return nil, nil, err
	}
	conditions, err := ds.LoadConditions(a.cfgDecision, resolve(workingDir, a.cfgConditions))
	if err != nil {
		return nil, nil, err
	}
	answers, err := ds.LoadAnswers(resolve(workingDir, a.cfgAnswers))
	if err != nil {
		return nil, nil, err
	}
	return conditions, answers, nil
}

// resolve joins a relative file flag to the working dir: cilock never chdirs
// into --workingdir.
func resolve(workingDir, file string) string {
	if file == "" || filepath.IsAbs(file) {
		return file
	}
	return filepath.Join(workingDir, file)
}

// gitRefusal gives a gitobject error its refusal code.
func gitRefusal(err error) error {
	var pe *gitobject.PathError
	switch {
	case errors.As(err, &pe):
		code := map[gitobject.PathKind]string{gitobject.PathAbsent: ds.CodePathAbsent, gitobject.PathSymlink: ds.CodePathSymlink,
			gitobject.PathSubmodule: ds.CodePathSubmodule, gitobject.PathNotRegular: ds.CodeNotRegularFile}[pe.Kind]
		return ds.Refuse(code, "%v", err)
	case errors.Is(err, gitobject.ErrTooLarge):
		return ds.Refuse(ds.CodeOverOneMiB, "the document exceeds %d bytes", ds.MaxDocBytes)
	case errors.Is(err, gitobject.ErrMismatch):
		return ds.Refuse(ds.CodeObjectMismatch, "%v", err)
	case errors.Is(err, gitobject.ErrBadRevision):
		return ds.Refuse(ds.CodeBadCommit, "%v", err)
	}
	return ds.Refuse(ds.CodeGit, "%v", err)
}

func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	conditions, answers, err := a.validateConfig(ctx.HumanSigner(), ctx.WorkingDir())
	if err != nil {
		return err
	}
	runCtx := ctx.Context()
	if runCtx == nil {
		runCtx = context.Background()
	}
	workDir := ctx.WorkingDir()
	if workDir == "" {
		workDir = "."
	}
	root, err := a.repo(workDir).Toplevel(runCtx)
	if err != nil {
		return ds.Refuse(ds.CodeGit, "not inside a git work tree: %v", err)
	}
	r := a.repo(root)
	commit, err := r.ResolveCommit(runCtx, a.cfgCommit)
	if err != nil {
		return gitRefusal(err)
	}
	path := a.cfgPaths[0]
	blob, doc, err := gitobject.BlobAtPath(runCtx, r, commit, path, ds.MaxDocBytes)
	if err != nil {
		return gitRefusal(err)
	}
	if !utf8.Valid(doc) {
		return ds.Refuse(ds.CodeNotUTF8, "document %q is not valid UTF-8; a JSON string cannot carry it exactly", path)
	}
	onDisk, err := ds.WorkingCopy(root, path)
	if err != nil {
		return err
	}
	if !bytes.Equal(onDisk, doc) {
		return ds.Refuse(ds.CodeDirtyWorkingCopy, "the working copy of %q differs from blob %s at commit %s; commit or discard the edit so you sign what you read", path, blob, commit)
	}
	// The decisions are read from the bytes about to be signed, never from
	// another copy of the doc.
	ids, err := DecisionIDs(string(doc))
	if err != nil {
		return err
	}
	if answers, err = ds.CheckAnswers(ids, a.cfgDecision, answers); err != nil {
		return err
	}
	origin, err := r.ConfigValue(runCtx, "remote.origin.url")
	if err != nil {
		return ds.Refuse(ds.CodeGit, "read the origin remote: %v", err)
	}
	uri, err := ds.SourceURI(origin)
	if err != nil {
		return err
	}
	return a.record(uri, commit, path, blob, doc, conditions, answers)
}

// stamp is signedAt's clock, UTC to the second.
func (a *Attestor) stamp() string { return a.now().UTC().Truncate(time.Second).Format(time.RFC3339) }

// CheckBeforeSigning is the statement builder's check (DSO-23), run by the
// workflow after every attestor and before anything is serialized or signed:
// the text about to be embedded must still have the digests shown. It also
// moves signedAt to this moment, the latest the predicate can still change,
// so the keyless login that follows is the only gap before the TSA time.
func (a *Attestor) CheckBeforeSigning() error {
	if err := ds.CheckContent(&a.Predicate); err != nil {
		return err
	}
	a.SignedAt = a.stamp()
	return nil
}

// record fills the predicate and subjects from the one read of the blob.
func (a *Attestor) record(uri, commit, path, blob string, doc []byte, conditions []ds.Condition, answers []ds.Answer) error {
	sum := sha256.Sum256(doc)
	a.Predicate = ds.Predicate{
		Source:     ds.Source{URI: uri, Digest: ds.SourceDigest{GitCommit: commit}},
		Path:       path,
		Blob:       blob,
		DocSHA256:  hex.EncodeToString(sum[:]),
		DocBytes:   len(doc),
		Content:    string(doc),
		Decision:   a.cfgDecision,
		Meaning:    a.cfgMeaning,
		Conditions: conditions,
		Answers:    answers,
		Signer:     ds.Signer{Name: a.cfgSignerName, Email: a.cfgSignerEmail, Kind: ds.SignerKindHuman},
		SignedAt:   a.stamp(),
		Supersedes: a.cfgSupersedes,
	}
	// Measured on the predicate as it will be emitted, conditions and answers
	// included: encoding/json writes '<', '>', '&' and control bytes as
	// six-byte escapes, so the raw 1 MiB rule does not bound this.
	encoded, err := json.Marshal(&a.Predicate)
	if err != nil {
		return err
	}
	if len(encoded) > MaxStatementBytes {
		return ds.Refuse(CodeStatementTooLarge, "the predicate serializes to %d bytes, over the %d-byte statement limit cilock signs; JSON escaping of '<', '>', '&' and control characters grows the %d-byte document", len(encoded), MaxStatementBytes, len(doc))
	}
	docDigests, err := cryptoutil.CalculateDigestSetFromBytes(doc, subjectHashes)
	if err != nil {
		return err
	}
	a.subjects = map[string]cryptoutil.DigestSet{
		"doc:" + path:          docDigests,
		"commithash:" + commit: {{Hash: crypto.SHA1}: commit},
	}
	// Shown before the signer's browser opens: the three §11.50 elements and
	// the bytes they cover. Caller strings are quoted, so a terminal escape
	// in a name or path is printed, not interpreted.
	log.Infof("(attestation/design-signoff) signing path=%s commit=%s blob=%s sha256=%s decision=%s meaning=%s signer=%s conditions=%d answers=%d",
		strconv.Quote(path), commit, blob, a.DocSHA256, a.Decision, a.Meaning, strconv.Quote(a.Signer.Name), len(conditions), len(answers))
	return nil
}

// Subjects names the document by its real digests and the commit by its id.
// The document subject is "doc:<path>", the design's fallback name (section
// 5.2): an output contract can only declare a subject by a fixed prefix.
func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	out := make(map[string]cryptoutil.DigestSet, len(a.subjects))
	for k, v := range a.subjects {
		out[k] = v
	}
	return out
}
