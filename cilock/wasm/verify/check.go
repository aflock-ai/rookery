package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	attpolicy "github.com/aflock-ai/rookery/attestation/policy"
	cilockpolicy "github.com/aflock-ai/rookery/cilock/internal/policy"
)

// CheckResult is what the Worker reads when a policy is uploaded: whether the
// sandbox can enforce it with this verifier, and every reason it cannot.
type CheckResult struct {
	Enforceable bool     `json:"enforceable"`
	Errors      []string `json:"errors,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
	Steps       []string `json:"steps,omitempty"`
}

// checkCore is `cilock policy validate -k OWNER.pub` on a signed policy, plus
// what the try sandbox needs before it holds a policy as pending:
//
//   - exactly one signature, and it verifies against the owner key;
//   - only publickey functionaries, no AI policies and no external
//     attestations (the sandbox has no network and no trust roots);
//   - every attestation's Rego compiles and evaluates under the verifier's own
//     evaluator (attestation/policy ProbeRegoEmptyPredicate), so a module that
//     calls http.send or any other blocked builtin is refused here, at upload,
//     and never held as if it could be enforced.
func checkCore(_ context.Context, policyJSON, publicKeyPEM []byte) CheckResult {
	fail := func(format string, a ...any) CheckResult {
		return CheckResult{Errors: []string{fmt.Sprintf(format, a...)}}
	}
	var env dsse.Envelope
	if err := json.Unmarshal(policyJSON, &env); err != nil {
		return fail("policy is not a DSSE envelope: %v", err)
	}
	if len(env.Signatures) != 1 {
		return fail("policy must carry exactly one signature, the owner's; it has %d", len(env.Signatures))
	}
	verifier, err := cryptoutil.NewVerifierFromReader(bytes.NewReader(publicKeyPEM))
	if err != nil {
		return fail("owner public key: %v", err)
	}
	v := cilockpolicy.ValidatePolicy(context.Background(), env, verifier)
	res := CheckResult{Errors: v.Errors, Warnings: v.Warnings}
	if v.Signature != cilockpolicy.SignatureVerified {
		res.Errors = append(res.Errors, "the policy signature does not verify against the owner key")
	}
	p, err := attpolicy.DecodePolicyEnvelope(env.PayloadType, env.Payload)
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("policy does not decode: %v", err))
		return res
	}
	res.Errors = append(res.Errors, sandboxRefusals(p)...)
	for name := range p.Steps {
		res.Steps = append(res.Steps, name)
	}
	sort.Strings(res.Steps)
	if len(p.Steps) == 0 {
		res.Errors = append(res.Errors, "policy has no steps")
	}
	res.Enforceable = v.Valid && len(res.Errors) == 0
	return res
}

// sandboxRefusals lists what the sandbox cannot enforce in a decoded policy.
func sandboxRefusals(p attpolicy.Policy) []string {
	var errs []string
	// validate accepts a publickeys entry with no key material (what
	// `cilock policy from-bundles` writes without -k); verify then fails on
	// every push, so it is refused here.
	if _, err := p.PublicKeyVerifiers(nil); err != nil {
		errs = append(errs, fmt.Sprintf("the policy's public keys do not load: %v", err))
	}
	if len(p.ExternalAttestations) > 0 {
		errs = append(errs, "external attestations are not supported in the sandbox")
	}
	for name, step := range p.Steps {
		for _, f := range step.Functionaries {
			if f.Type != "publickey" {
				errs = append(errs, fmt.Sprintf("step %s: only publickey functionaries are supported in the sandbox, not %q", name, f.Type))
			}
		}
		for i, att := range step.Attestations {
			errs = append(errs, attestationRefusals(name, i, att)...)
		}
	}
	return errs
}

// attestationRefusals: no AI policies, and Rego the verifier's own evaluator
// can run once (so a blocked builtin such as http.send is refused at upload).
func attestationRefusals(step string, i int, att attpolicy.Attestation) []string {
	var errs []string
	if len(att.AiPolicies) > 0 {
		errs = append(errs, fmt.Sprintf("step %s, attestation %d: AI policies are not supported in the sandbox", step, i))
	}
	if _, err := attpolicy.ProbeRegoEmptyPredicate(att.RegoPolicies); err != nil {
		errs = append(errs, fmt.Sprintf("step %s, attestation %d (%s): the verifier cannot evaluate this Rego: %v", step, i, att.Type, err))
	}
	return errs
}
