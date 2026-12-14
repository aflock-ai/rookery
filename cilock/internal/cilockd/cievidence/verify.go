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

// Package cievidence decides whether the collection a ci_run left is that run's
// evidence (docs/design/planned/cilockd-agent-led-gates.md section 3, the last
// safety check, and section 9 slice R1). The measured command runs as the same
// user as the daemon and can write the file `cilock run` left, so nothing in it
// counts until Verify passes. What Verify cannot rule out is a build that signs
// as the agent itself, which shares the agent's credential store: the evidence
// is Declared (#25463).
package cievidence

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/timestamp"
)

const (
	// maxEnvelope bounds what is parsed of one collection.
	maxEnvelope = 64 << 20

	// NonceVariable is the environment variable a run's nonce is given under;
	// the environment attestor records it in the signed collection.
	NonceVariable = "CILOCKD_RUN"

	environmentType = "https://aflock.ai/attestations/environment/v0.1"
	gitType         = "https://aflock.ai/attestations/git/v0.1"
	// commandRunType is the one command-run predicate an untraced `cilock run`
	// signs (plugins/attestors/commandrun V02PredicateType).
	commandRunType = "https://aflock.ai/attestations/command-run/v0.2"
	// statementType and payloadType are what `cilock run` signs: an in-toto v1
	// statement under the in-toto DSSE payload type.
	statementType = "https://in-toto.io/Statement/v1"
	payloadType   = "application/vnd.in-toto+json"
)

// NonceSubject is the subject the run's `cilock run` is started with, so the
// platform can list every collection stored under this run.
func NonceSubject(nonce string) string { return "cilockd-run:" + nonce }

// Trust is what a collection's signatures are checked against: the platform's
// own CA and TSA, as its discovery document publishes them (TrustFromPlatform),
// never anything the agent or the collection supplied.
type Trust struct {
	Roots         []*x509.Certificate
	Intermediates []*x509.Certificate
	Timestampers  []timestamp.TimestampVerifier
}

// Want is what the run was started as. Every field is required: an empty one
// is a refusal, never "any".
type Want struct {
	Signer string   // the enrolled agent's SPIFFE identity, read when the run started
	Step   string   // the step name `cilock run --step` was given
	Nonce  string   // the value only this run's environment carried
	Commit string   // the commit the registered checkout was at
	Argv   []string // the command the run was asked to measure
}

// ErrUnverified is wrapped by every refusal. The text is constant: nothing the
// collection says reaches the agent.
var ErrUnverified = errors.New("the collection is not this run's evidence")

func unverified(why string) error { return fmt.Errorf("%w: %s", ErrUnverified, why) }

// Verify says whether raw is a collection signed only by want.Signer, every
// signature verifying to tr's CA at a TSA-verified time, named for want.Step,
// whose environment attestation records want.Nonce, whose git attestation
// records want.Commit, and whose one command-run attestation records exactly
// want.Argv. The nonce ties it to this run, the commit to the checkout the run
// was admitted for, and the command to what was asked: a nested `cilock run`
// inherits the nonce and can leave a genuinely signed collection of another
// command.
func Verify(raw []byte, tr Trust, want Want) error {
	if len(raw) == 0 || len(raw) > maxEnvelope {
		return unverified("the collection is empty or too large")
	}
	if !complete(tr, want) {
		return unverified("the platform's trust or what the run was started as is not known")
	}
	var env dsse.Envelope
	if err := json.Unmarshal(raw, &env); err != nil || len(env.Signatures) == 0 || env.PayloadType != payloadType {
		return unverified("the collection is not a signed in-toto envelope")
	}
	checked, err := env.Verify(dsse.VerifyWithRoots(tr.Roots...), dsse.VerifyWithIntermediates(tr.Intermediates...), dsse.VerifyWithTimestampVerifiers(tr.Timestampers...))
	if err != nil || len(checked) != len(env.Signatures) {
		return unverified("a signature on the collection does not verify to the platform's CA at a trusted time")
	}
	if !allSignedBy(checked, want.Signer) {
		return unverified("the collection is not signed by the enrolled agent alone")
	}
	return checkStatement(env.Payload, want)
}

// checkStatement holds the signed statement to want: a collection statement
// for the step, with this run's nonce, the admitted commit and the asked argv.
func checkStatement(payload []byte, want Want) error {
	st, ok := parseStatement(payload)
	switch {
	case !ok || st.Type != statementType || !attestation.IsCollectionType(st.PredicateType) || st.Predicate.Name != want.Step:
		return unverified("the collection is not for the step that ran")
	case !st.has(environmentType, func(a attestationBody) bool { return a.Variables[NonceVariable] == want.Nonce }):
		return unverified("the collection is not from this run")
	case !st.has(gitType, func(a attestationBody) bool { return a.CommitHash == want.Commit }):
		return unverified("the collection does not record the commit the run was admitted for")
	}
	cr, ok := st.commandRun()
	if !ok || !slices.Equal(cr.Cmd, want.Argv) {
		return unverified("the collection does not record exactly the command the run was asked for")
	}
	return nil
}

// complete says every field Verify needs is set: an empty one is never "any".
func complete(tr Trust, w Want) bool {
	return len(tr.Roots) > 0 && len(tr.Timestampers) > 0 && w.Signer != "" && w.Step != "" &&
		w.Nonce != "" && w.Commit != "" && len(w.Argv) > 0
}

// CollectionExitCode is the exit code the collection's one command-run
// attestation records. It proves nothing by itself: call it on a collection
// Verify admitted.
func CollectionExitCode(raw []byte) (int, bool) {
	var env dsse.Envelope
	if json.Unmarshal(raw, &env) != nil {
		return 0, false
	}
	st, ok := parseStatement(env.Payload)
	if !ok {
		return 0, false
	}
	cr, ok := st.commandRun()
	if !ok || cr.ExitCode == nil {
		return 0, false
	}
	return *cr.ExitCode, true
}

// attestationBody is the union of the attestation fields read here. Each body
// is decoded only for the type that is being read, so another attestor's
// fields, whatever their shape, cannot make the collection unreadable.
type attestationBody struct {
	Variables  map[string]string `json:"variables"`
	CommitHash string            `json:"commithash"`
	Cmd        []string          `json:"cmd"`
	ExitCode   *int              `json:"exitcode"`
}

type statement struct {
	Type          string `json:"_type"`
	PredicateType string `json:"predicateType"`
	Predicate     struct {
		Name         string `json:"name"`
		Attestations []struct {
			Type        string          `json:"type"`
			Attestation json.RawMessage `json:"attestation"`
		} `json:"attestations"`
	} `json:"predicate"`
}

func parseStatement(payload []byte) (statement, bool) {
	var st statement
	if err := json.Unmarshal(payload, &st); err != nil {
		return statement{}, false
	}
	return st, true
}

// has reports that the collection holds exactly one attestation of type ty,
// that its body decodes, and that ok holds for it. A second one is refused
// whatever it says: two git attestations naming two commits, or two
// environment records with two nonces, are conflicting evidence.
func (st statement) has(ty string, ok func(attestationBody) bool) bool {
	var found []json.RawMessage
	for _, a := range st.Predicate.Attestations {
		if a.Type == ty {
			found = append(found, a.Attestation)
		}
	}
	var b attestationBody
	return len(found) == 1 && json.Unmarshal(found[0], &b) == nil && ok(b)
}

// commandRun is the collection's command-run attestation, only when there is
// exactly one under exactly commandRunType and no other attestation names
// command-run at all: a URI that merely contains the name is a look-alike a
// build can sign, so it refuses the whole collection.
func (st statement) commandRun() (attestationBody, bool) {
	var found []attestationBody
	for _, a := range st.Predicate.Attestations {
		switch {
		case a.Type == commandRunType:
			var b attestationBody
			if json.Unmarshal(a.Attestation, &b) != nil {
				return attestationBody{}, false
			}
			found = append(found, b)
		case strings.Contains(strings.ToLower(a.Type), "command-run"):
			return attestationBody{}, false
		}
	}
	if len(found) != 1 {
		return attestationBody{}, false
	}
	return found[0], true
}

// allSignedBy is true when every checked signature verified and its
// certificate carries exactly one URI SAN, the wanted identity.
func allSignedBy(checked []dsse.CheckedVerifier, want string) bool {
	for _, c := range checked {
		xv, ok := c.Verifier.(*cryptoutil.X509Verifier)
		if c.Error != nil || !ok {
			return false
		}
		leaf := xv.Certificate()
		if leaf == nil || len(leaf.URIs) != 1 || leaf.URIs[0].String() != want {
			return false
		}
	}
	return true
}
