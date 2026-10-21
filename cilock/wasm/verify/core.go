// wasm/verify is cilock's offline, key-only policy verification, built for
// WebAssembly so a Worker (try.pushgate.dev) can run the real verifier instead
// of a re-implementation. It is the path `cilock verify --offline -p POLICY
// -k PUB -a ATT... -s sha1:COMMIT` takes, with the files already in memory.
//
// This file is the pure half: no js imports, so native code and tests run the
// exact function the wasm build exports (main_wasm.go wraps it).
package main

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/aflock-ai/rookery/attestation/workflow"

	// workflow.Verify runs through the policyverify attestor; it verifies, it never executes.
	_ "github.com/aflock-ai/rookery/plugins/attestors/policyverify"
)

// Result is what the Worker reads: the verdict, and why, per policy step.
type Result struct {
	Passed  bool              `json:"passed"`
	Error   string            `json:"error,omitempty"`
	Steps   map[string]string `json:"steps,omitempty"`
	Reasons []string          `json:"reasons,omitempty"`
}

var commitRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

// verifyCore verifies the signed policy against the attestation envelopes for
// one git commit. The commit is bound as a sha1 subject, as `-s sha1:<commit>`
// does on the command line. Unregistered attestation types decode as raw JSON
// (attestation.RawAttestation), which is what Rego evaluates, so no attestor
// plugin is linked.
func verifyCore(ctx context.Context, policyJSON, publicKeyPEM []byte, attestations [][]byte, commit string) Result {
	fail := func(format string, a ...any) Result { return Result{Error: fmt.Sprintf(format, a...)} }
	if !commitRe.MatchString(commit) {
		return fail("commit must be 40 lowercase hex characters")
	}
	var policyEnv dsse.Envelope
	if err := json.Unmarshal(policyJSON, &policyEnv); err != nil {
		return fail("policy is not a DSSE envelope: %v", err)
	}
	verifier, err := cryptoutil.NewVerifierFromReader(bytes.NewReader(publicKeyPEM))
	if err != nil {
		return fail("policy public key: %v", err)
	}
	mem := source.NewMemorySource()
	for i, raw := range attestations {
		var env dsse.Envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return fail("attestation %d is not a DSSE envelope: %v", i, err)
		}
		if err := mem.LoadEnvelope(fmt.Sprintf("attestation-%d.json", i), env); err != nil {
			return fail("attestation %d: %v", i, err)
		}
	}
	subjects := []cryptoutil.DigestSet{{cryptoutil.DigestValue{Hash: crypto.SHA1}: commit}}
	vr, verr := workflow.Verify(ctx, policyEnv, []cryptoutil.Verifier{verifier},
		workflow.VerifyWithSubjectDigests(subjects),
		workflow.VerifyWithCollectionSource(mem),
		// A verify reads no files; naming the directory keeps it off os.Getwd,
		// which js/wasm in a Worker does not have.
		workflow.VerifyWithRunOptions(workflow.RunWithAttestationOpts(attestation.WithWorkingDir("/"))),
	)
	res := Result{Passed: verr == nil, Steps: map[string]string{}}
	if verr != nil {
		res.Error = verr.Error()
	}
	names := make([]string, 0, len(vr.StepResults))
	for name := range vr.StepResults {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		sr := vr.StepResults[name]
		if sr.HasPassed() {
			res.Steps[name] = "passed"
			continue
		}
		res.Steps[name] = "failed"
		for _, r := range sr.Rejected {
			if r.Reason != nil {
				res.Reasons = append(res.Reasons, name+": "+r.Reason.Error())
			}
		}
	}
	return res
}
