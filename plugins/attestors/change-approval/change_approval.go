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

// Package changeapproval records a person's approval of one exact change.
// The predicate lives in attestation/changeapproval, which a verifier imports
// to validate the same shape. Design: docs/design/planned/policy-drafting.md
// section 6 (judge).
package changeapproval

import (
	"crypto"
	_ "embed"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	ca "github.com/aflock-ai/rookery/attestation/changeapproval"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/invopop/jsonschema"
)

const (
	Name    = "change-approval"
	Type    = ca.Type
	RunType = attestation.PreMaterialRunType
)

//go:embed detector.yaml
var detectorYAML []byte

var (
	_ attestation.Attestor  = &Attestor{}
	_ attestation.Subjecter = &Attestor{}
)

// ErrNotHuman refuses a run that does not sign through the --human login.
var ErrNotHuman = errors.New("a change approval is signed only through the --human browser login; " +
	"run cilock attest --human (an enrolled agent or a stored key would sign an approval no person gave)")

func option(name, desc string, set func(*Attestor, string)) *registry.ConfigOption[attestation.Attestor, string] {
	return registry.StringConfigOption(name, desc, "",
		func(a attestation.Attestor, val string) (attestation.Attestor, error) {
			att, ok := a.(*Attestor)
			if !ok {
				return a, fmt.Errorf("unexpected attestor type: %T is not a change-approval attestor", a)
			}
			set(att, val)
			return att, nil
		})
}

func init() {
	attestation.RegisterAttestation(Name, Type, RunType,
		func() attestation.Attestor { return New() },
		option("repository", "Repository the change is in, github.com/<owner>/<repo>. Required.",
			func(a *Attestor, v string) { a.Repository = v }),
		option("base", "Full commit id the change is based on (the protected branch tip the gate diffed from). Required.",
			func(a *Attestor, v string) { a.BaseCommit = v }),
		option("head", "Full commit id of the exact change being approved. Required.",
			func(a *Attestor, v string) { a.HeadCommit = v }),
		option("changes-digest", "Hex sha256 of the observed changes the gate showed for base..head. Required.",
			func(a *Attestor, v string) { a.ChangesDigest = v }),
		option("release-digest", "Hex sha256 of the policy release the approval is for. Required.",
			func(a *Attestor, v string) { a.ReleaseDigest = v }),
		option("watchpoints", "Path to a JSON array of {id, path, category}: the touched sensitive watchpoints you reviewed.",
			func(a *Attestor, v string) { a.cfgWatchpoints = v }),
		option("signer-email", "Email you sign in as; a verifier requires it to equal the certificate's email. Required.",
			func(a *Attestor, v string) { a.SignerEmail = v }),
	)
	detection.Register(Name, detectorYAML)
}

// Attestor signs a ca.Predicate; its exported fields are the predicate.
type Attestor struct {
	ca.Predicate

	cfgWatchpoints string
	now            func() time.Time
}

func New() *Attestor {
	return &Attestor{
		Predicate: ca.Predicate{Decision: ca.DecisionApprove, Watchpoints: []ca.Watchpoint{}},
		now:       time.Now,
	}
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }

// Schema is the predicate's JSON schema.
func (a *Attestor) Schema() *jsonschema.Schema { return jsonschema.Reflect(&a.Predicate) }

// Attest refuses anything but a person's --human signature first, so a run an
// agent would sign reads nothing, then validates every field.
func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	if !ctx.HumanSigner() {
		return ErrNotHuman
	}
	file := a.cfgWatchpoints
	if file != "" && !filepath.IsAbs(file) {
		file = filepath.Join(ctx.WorkingDir(), file)
	}
	ws, err := ca.LoadWatchpoints(file)
	if err != nil {
		return err
	}
	a.Watchpoints = ws
	a.Decision = ca.DecisionApprove
	a.ApprovedAt = a.now().UTC().Truncate(time.Second)
	if err := a.Validate(); err != nil {
		return fmt.Errorf("change-approval: %w", err)
	}
	log.Infof("(attestation/change-approval) approving %s %s..%s changes=%s release=%s watchpoints=%d signer=%s",
		a.Repository, a.BaseCommit, a.HeadCommit, a.ChangesDigest, a.ReleaseDigest, len(a.Watchpoints), a.SignerEmail)
	return nil
}

// Subjects names the head commit the way the review attestors do
// ("commitsha:<id>", the id as a sha1 digest value), so evidence for the
// commit finds the approval, and the observed changes by their digest.
//
// A sha1 head also gets "<Type>/commithash:<id>". That is the shape an
// external attestation's commitSubject admits (it must end in "/commithash:"),
// so a policy that declares commitSubject "<Type>/commithash:" finds the
// approval when the verify is seeded by the commit (--subjects sha1:<head>).
// The bare "commitsha:" name cannot be declared there.
func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	out := map[string]cryptoutil.DigestSet{}
	if a.HeadCommit == "" {
		return out
	}
	hash := crypto.SHA1
	if len(a.HeadCommit) == 64 {
		hash = crypto.SHA256
	}
	out["commitsha:"+a.HeadCommit] = cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: hash}: a.HeadCommit}
	if hash == crypto.SHA1 {
		out[Type+"/commithash:"+a.HeadCommit] = cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: hash}: a.HeadCommit}
	}
	if a.ChangesDigest != "" {
		out["changes:"+a.ChangesDigest] = cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: a.ChangesDigest}
	}
	return out
}
