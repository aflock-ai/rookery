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

package policy

import "sync/atomic"

// HardeningOptions gates the opt-in ENFORCEMENT of the policy-verification
// hardening findings tracked in issue #6266. Every field defaults to false: with
// the zero value the verifier behaves exactly as it always has and only a loud
// WARN fires for each dangerous configuration (the warnings shipped in #6276).
// Setting a field to true turns the corresponding WARN into a hard rejection.
//
// Why a process-wide toggle rather than a per-Verify option: the affected checks
// live in Functionary.Validate, checkCertConstraint, EvaluateRegoPolicy and
// Policy.Validate. Those functions are reached from many call sites — including
// direct callers in the embedding application (Judge, cilock) and the detector
// tests — none of which carry a verifyOptions value. Threading an options struct
// through every one of those signatures would churn the public API for a set of
// flags that are ALL off by default. Instead an embedder opts in ONCE at startup
// via SetHardening, and flipping a default here is the single-line change to make
// enforcement the default. This matches Cole's warn-first doctrine on #6266:
// warn autonomously now, enforce only on explicit direction.
//
// NOT covered here: R3_201 (cross-step rego input reshaping) is warn-only by
// design — the issue itself blesses "a WARNING on detected legacy input refs" as
// the fix, and turning it into a hard reject would require statically detecting
// which rego modules reference the old top-level input shape. That warning ships
// unconditionally in buildRegoInput; there is no flag for it.
type HardeningOptions struct {
	// EnforceCertConstraintOnKeyIDMatch (R3_184) runs CertConstraint.Check even
	// when a functionary's PublicKeyID matches the verifier's key ID. Today the
	// key-ID match short-circuits Functionary.Validate BEFORE the constraint runs,
	// so a functionary that sets BOTH fields has its certificate constraint
	// silently ignored on a key-ID match — a spec violation. When enforced, a raw
	// public-key verifier cannot satisfy an X.509 constraint, so a CertConstraint
	// set alongside a PublicKeyID on a non-X509 verifier fails closed.
	EnforceCertConstraintOnKeyIDMatch bool

	// RejectEmptyConstraintEmptyField (R3_181) rejects an empty SAN constraint
	// matched against an empty cert field instead of treating it as a no-op pass.
	// On its own the no-op pass is benign, but combined with permissive roots
	// (Roots=["*"]) it makes identity verification vacuous.
	RejectEmptyConstraintEmptyField bool

	// RejectDuplicateRegoPackage (R3_183) rejects a set of rego modules in which
	// two modules declare the same package name. OPA merges same-package modules,
	// so a second module can add or shadow rules (e.g. redefine a helper to always
	// pass) in the merged package. Policies are signed/trusted input so this is a
	// footgun rather than a live bypass, but enforcing it removes the footgun.
	RejectDuplicateRegoPackage bool

	// EnforceStepNameCoherence (R3_185 / R3_187 / R3_209) rejects, at
	// Policy.Validate time, any step whose Name is empty or disagrees with its map
	// key. The map key is authoritative during search/result-merge while Step.Name
	// drives the collection-name filter and artifact lookup; when they disagree the
	// policy fails LATER at verify with a misleading "no passed collections" error.
	// Enforcing turns that into a clear load-time error. Real policies always set
	// Name == key (see cilock policy_from_bundles.go), so enforcement only rejects
	// genuinely misconfigured policies.
	EnforceStepNameCoherence bool

	// EnforceAllowedUntracked (#9815) makes Step.AllowedUntracked a hard
	// chain-of-custody check: in a step with artifactsFrom, a material that no
	// accepted upstream collection produced and that matches no
	// AllowedUntracked glob rejects the collection. With the flag off, the
	// verifier keeps the pre-#9815 behavior (such materials are ignored) and
	// only logs a WARN naming them. It is in EnforcedHardening, which the
	// cilock CLI and Judge's in-process verifier both install at startup; only
	// the library zero value leaves it off, because real chains carry materials
	// the upstream step never produced (a build walks the whole checkout; trace
	// mode records libc and the toolchain) and older policies never needed an
	// allow-list.
	EnforceAllowedUntracked bool

	// RejectUnknownConstraintMembers (#13103) refuses, at decode, a v0.1 policy
	// whose functionary, certConstraint, certConstraint.extensions or
	// timestampConstraint carries a member the verifier does not declare
	// (source_repository_uri for SourceRepositoryURI). v0.1 decodes leniently,
	// so without it that member is dropped, the pin it names is never checked,
	// and only a WARN names it. v0.2 refuses every unknown member regardless.
	RejectUnknownConstraintMembers bool

	// RejectDemoKey refuses a policy that trusts the well-known demo key
	// (attestation/demokey), whose private half is published so `cilock run
	// --pushgate-demo` can sign without a key of the visitor's own. Anyone can
	// sign anything with it, so a real policy that lists it accepts forgeries.
	// Only the Pushgate try sandbox's verifier turns this off.
	RejectDemoKey bool

	// EnforceRegoComparableTypes refuses an admit when evaluating the deny
	// rules ran an ordering comparison (<, <=, >, >=, in any spelling) whose
	// two operands are of different types. Rego orders mixed types by type
	// rather than failing, so `input.critical > 0` is false for null or
	// false and `input.approvals < 2` is false for "1": the deny never fires.
	// The check sees the operands' values at evaluation time (regotypes.go)
	// and names the comparison's source and both types. Explicit coercion
	// (to_number) or a type guard (is_number) passes. Not in
	// EnforcedHardening yet: a replay of past verifications decides when it
	// joins.
	EnforceRegoComparableTypes bool

	// EnforceTimestampSignerFreshness makes the lower bounds of a
	// timestampConstraint (maxAge and notBefore) bound the SIGNING time, not
	// only the TSA time. An RFC 3161 token proves the signature existed by
	// genTime, and it is an unsigned attribute over the signature bytes, so
	// anyone holding an old envelope can drop its token, get a fresh one from a
	// TSA the policy trusts, and pass maxAge or notBefore with old evidence.
	// With the flag on, each signer those bounds count must also bound its
	// signing time from below: an X.509 leaf's NotBefore must be no earlier
	// than now − maxAge − 5 minutes and no earlier than notBefore (a keyless
	// certificate, valid for minutes, issued at signing, always is), and a raw
	// or KMS key signer, which has no such bound, never satisfies either.
	// notAfter is an upper bound, which the token does prove, and is not read.
	//
	// Limit: NotBefore is a real lower bound only when each signature has its
	// own key (keyless). The certificate is unsigned envelope data too, so for
	// a CA that re-issues certificates over the same key, a newer certificate
	// can be swapped onto an old signature, and the bound is only as good as
	// that CA's key-reuse policy.
	//
	// It applies to the step-level check (at least one functionary-matched
	// signer must qualify) and to every signer a threshold counts. It does not
	// apply to nested externals (admitExternal): they judge the window against
	// the signed predicate.timeVerified as well, which a re-stamp cannot move.
	// Rego that compares input.collection.tsaTime with a bound is the author's
	// own rule and is not covered. Off by default and not in
	// EnforcedHardening: a replay of past verifications decides when it joins.
	EnforceTimestampSignerFreshness bool

	// EnforceRegoTraceUndefined (docs/design/planned/rego-trace-undefined.md) adds an
	// observer on the engine's own evaluation (regotrace.go) beside the
	// syntactic missing-field check (regostrict.go): an admit that rests on a
	// deny body, or a helper, function or comprehension it reaches, reading a
	// field the attestation lacks is refused, with the same error, when
	// either check refuses. Off, the verdicts are today's. Not in
	// EnforcedHardening: a replay of past verifications decides when it joins.
	EnforceRegoTraceUndefined bool

	// RequireDeclaredAlgorithms refuses, when the policy's keys load, a
	// publickeys entry with no algorithm and a root with no leafAlgorithms
	// (crypto-agility.md §3.2): without one the key's type and its PEM header
	// pick the signature scheme. Off, an undeclared entry or root verifies as
	// before. Not in EnforcedHardening: every
	// policy written so far declares nothing.
	RequireDeclaredAlgorithms bool
}

// hardening holds the process-wide hardening options. Unset (nil) it reads as
// the zero value, the warn-first default: no enforcement, behavior identical to
// pre-#6266. Atomic (#25916): cilock's root command installs the options on
// every run, and an in-process caller that runs two commands at once (the cli
// tests' concurrent attaches) wrote them concurrently.
var hardening atomic.Pointer[HardeningOptions]

// Hardening returns the process-wide hardening options currently in effect.
func Hardening() HardeningOptions {
	if h := hardening.Load(); h != nil {
		return *h
	}
	return HardeningOptions{}
}

// SetHardening replaces the process-wide hardening options. Intended to be called
// once at application startup to opt in to enforcement, and by tests. It is safe
// to call concurrently with itself and with Hardening; a verification that is
// already running may read the old options in one check and the new in another.
func SetHardening(h HardeningOptions) { hardening.Store(&h) }

// EnforcedHardening is the full #6266 enforcement set: every hardening flag this
// package exposes, turned on, except the flags that wait on a replay of past
// verifications. It is the single definition that embedders install
// (the cilock CLI by default, Judge's in-process verifier at startup) so the two
// cannot drift. A new HardeningOptions field must be enabled here, unless
// TestEnforcedHardeningEnablesEveryFlag names it as pending a replay.
func EnforcedHardening() HardeningOptions {
	return HardeningOptions{
		EnforceCertConstraintOnKeyIDMatch: true, // R3_184
		RejectEmptyConstraintEmptyField:   true, // R3_181
		RejectDuplicateRegoPackage:        true, // R3_183
		EnforceStepNameCoherence:          true, // R3_185/187/209
		EnforceAllowedUntracked:           true, // #9815
		RejectUnknownConstraintMembers:    true, // #13103
		RejectDemoKey:                     true, // pushgate demo key
	}
}
