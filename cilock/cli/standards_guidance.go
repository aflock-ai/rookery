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

package cli

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/aflock-ai/rookery/attestation/standards/boundaryjudge"
	"github.com/aflock-ai/rookery/attestation/workflow"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	alpsevidence "github.com/aflock-ai/rookery/plugins/attestors/alps-evidence"
)

// slsaProvenancePrefix is the predicate-type prefix of SLSA provenance.
const slsaProvenancePrefix = "https://slsa.dev/provenance/"

// detectInvokingAgent reports whether a coding agent is in cilock's process
// ancestry, using the same walk the alps-evidence attestor signs. It is used
// only to choose how next steps are phrased; it never reaches evidence. A
// package var so tests pin the audience without a real process tree.
var detectInvokingAgent = func() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	d := alpsevidence.NewDetector(alpsevidence.NewOSProcessSource(), alpsevidence.DefaultProviders())
	d.DigestSizeLimit = 0 // the verdict is all we need; never hash a 300MB agent binary for it
	wd, _ := os.Getwd()
	det, err := d.Detect(ctx, os.Getpid(), wd)
	return err == nil && det.Status == alpsevidence.StatusDetected
}

// runAudience picks agent phrasing when an enrolled agent signed, when the
// run's own alps-evidence attestor detected an agent, or, when that attestor
// was not selected, when a fresh ancestry walk finds one. An alps-evidence
// verdict of not-detected is final: the walk is not repeated to overrule it.
func runAudience(s *options.RunSummary, attestors []attestation.Attestor) string {
	if s.AgentPrincipal != "" {
		return standards.AudienceAgent
	}
	for _, a := range attestors {
		if ae, ok := a.(*alpsevidence.Attestor); ok {
			if ae.Status == alpsevidence.StatusDetected {
				return standards.AudienceAgent
			}
			return standards.AudienceHuman
		}
	}
	if detectInvokingAgent() {
		return standards.AudienceAgent
	}
	return standards.AudienceHuman
}

// runObservations collects what this run actually showed: the signed
// collection's envelope (its leaf and timestamps), the attestor outcomes, and
// the signing path. getenv is consulted for two facts only: whether this is
// CI (which chooses CI-shaped steps) and, when the leaf carries no
// runner-environment extension, whether GitHub reports a hosted runner.
//
// Each signature is its own observation: a timestamp over one signature says
// nothing about when another existed, so a signature's timestamp and leaf are
// never combined with another's. It returns the observation with the highest
// SLSA ceiling and the one with the highest ALPS ceiling, which can differ.
//
// anchor returns the pinned platform anchor (runPlatformAnchor). It is called
// at most once, and only when some signature could reach ALPS-1 on it: a leaf
// naming a non-human principal, with a timestamp of its own, on a run that did
// not fail. Every other run skips the discovery fetch it costs.
func runObservations(s *options.RunSummary, results []workflow.RunResult, runFailed bool, getenv func(string) string, anchor func() []*x509.Certificate) (slsa, alps standards.Observations) {
	facts := signedCollectionFacts(results)
	cands := make([]standards.Observations, 0, len(facts))
	var roots []*x509.Certificate
	resolved := false
	for _, env := range facts {
		// A certificate names its own principal (the leaf's SANs and
		// issuer), so the run's summary-wide identity never overrides it.
		// The summary identity stands in only for the run's single
		// signature when that signature carries no certificate; beside
		// others, a signature with no certificate is a key's.
		env.runSigner = len(facts) == 1
		o := runObservation(s, env, runFailed, getenv)
		if o.Signed && o.Timestamped && env.cert != nil &&
			(o.Principal == standards.PrincipalAgent || o.Principal == standards.PrincipalWorkflow) {
			if !resolved {
				roots, resolved = anchor(), true
			}
			o.ChainsToPlatformAnchor = leafChainsToAnchor(env, roots)
		}
		cands = append(cands, o)
	}
	return bestPerStandard(cands)
}

// leafChainsToAnchor is chainsToAnchor for the leaf this run was just issued:
// that signature's own certificate, through that signature's own
// intermediates only, now, for code signing. Another signature's chain is
// never lent to it.
func leafChainsToAnchor(env envelopeFacts, anchor []*x509.Certificate) bool {
	if env.cert == nil || len(anchor) == 0 {
		return false
	}
	v, err := cryptoutil.NewX509Verifier(env.cert, env.intermediates, nil, time.Now())
	if err != nil {
		return false
	}
	return chainsToAnchor(v, anchor)
}

// runPlatformAnchor is the platform anchor for `cilock run`: the discovery
// trust bundle's self-signed roots, only when this machine already holds a
// trust-on-first-use pin for platformURL and every stored pin equals the
// bundle served now (docs/design/alps1-ceiling.md, "The platform anchor").
// It only reads pins. Recording one is `cilock verify`'s job (and `cilock git
// verify`'s): a run never adopts a bundle, so a machine with no pin, such as a
// CI job with no `cilock login`, gets no anchor and reports ALPS-0. An error
// reading a pin store or fetching discovery is no anchor, never a lower bar.
func runPlatformAnchor(platformURL string) []*x509.Certificate {
	if platformURL == "" {
		return nil
	}
	pins, err := runAnchorPins(platformURL)
	if err != nil || len(pins) == 0 {
		return nil
	}
	disc, err := discoverPlatform(platformURL)
	if err != nil || disc == nil || disc.Signing == nil {
		return nil
	}
	return anchorFromPins(disc.Signing.TrustBundlePEM, pins...)
}

// discoverPlatform is a seam so tests never fetch discovery.
var discoverPlatform = platformconfig.Discover

// runAnchorPins reads, without writing, the trust pins this machine holds for
// platformURL: the enrolled agent's (active, then pending) and the human
// session's, expired or not. Both bind: a run signed as the agent must not
// trust a bundle the human session's pin already refuses, and the reverse.
func runAnchorPins(platformURL string) ([]string, error) {
	var pins []string
	agent, err := gitVerifyAgentPinner(platformURL)
	if err != nil {
		return nil, err
	}
	if agent != nil && agent.TrustBundleSPKI != "" {
		pins = append(pins, agent.TrustBundleSPKI)
	}
	human, err := auth.LookupAnyIncludingExpired(platformURL)
	if err != nil {
		return nil, err
	}
	if human != nil && human.TrustBundleSPKI != "" {
		pins = append(pins, human.TrustBundleSPKI)
	}
	return pins, nil
}

// anchorFromPins returns bundle's self-signed roots when at least one pin is
// stored and every stored pin equals the bundle's SHA-256 (lower-case hex, as
// every pin writer records it). Empty pins are "none stored" and ignored.
func anchorFromPins(bundle string, pins ...string) []*x509.Certificate {
	if bundle == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(bundle))
	got := hex.EncodeToString(sum[:])
	matched := false
	for _, p := range pins {
		if p == "" {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(p), []byte(got)) != 1 {
			return nil
		}
		matched = true
	}
	if !matched {
		return nil
	}
	return platformAnchorRoots([]byte(bundle))
}

func runObservation(s *options.RunSummary, env envelopeFacts, runFailed bool, getenv func(string) string) standards.Observations {
	var o standards.Observations
	o.Signed = !runFailed && env.signed
	o.Timestamped = env.timestamped
	leaf, hasLeaf := env.leaf, env.hasLeaf
	for _, a := range s.Attestors {
		if a.Name == "slsa" && a.Status == options.AttestorStatusRan {
			o.Provenance = true
		}
	}
	o.Principal = runPrincipal(s, leaf, hasLeaf, env.runSigner)
	gha := getenv("GITHUB_ACTIONS") == envTrue
	// The leaf is the authority on the runner; the GitHub job environment is a
	// fallback only for a GitHub workflow signature whose leaf carries no
	// runner-environment at all (or the run's own certificate-less workflow
	// signature). A human's or a key's signature is not the runner's, and
	// neither is another provider's or a tenant CI issuer's: GitHub's
	// variables say nothing about where a Jenkins or GitLab job ran.
	o.HostedRunner = standards.IsProviderHostedRunner(leaf.RunnerEnvironment) ||
		(o.Principal == standards.PrincipalWorkflow && (!hasLeaf || leaf.CI == standards.CIGitHub) &&
			leaf.RunnerEnvironment == "" && gha && getenv("RUNNER_ENVIRONMENT") == standards.RunnerGitHubHosted)
	o.TrustedBuilder = leaf.IsTrustedBuilder()
	o.CIPlatform = leaf.CI
	if o.CIPlatform == "" {
		o.CIPlatform = ciFromEnv(getenv)
	}
	o.CI = o.CIPlatform != "" || getenv("CI") == envTrue || o.Principal == standards.PrincipalWorkflow
	return o
}

// bestPerStandard picks, from per-signer observations, the one supporting the
// highest SLSA ceiling (ALPS breaking ties) and the one supporting the highest
// ALPS ceiling (SLSA breaking ties). A ceiling is an upper bound per standard,
// so each standard is maximised on its own evidence. No candidates gives the
// zero observation (unsigned) for both.
func bestPerStandard(cands []standards.Observations) (slsa, alps standards.Observations) {
	for i, o := range cands {
		if i == 0 || betterSLSA(o, slsa) {
			slsa = o
		}
		if i == 0 || betterALPS(o, alps) {
			alps = o
		}
	}
	return slsa, alps
}

func betterSLSA(a, b standards.Observations) bool {
	sa, sb := standards.DeriveSLSA(a.SLSAEvidence()), standards.DeriveSLSA(b.SLSAEvidence())
	if sa != sb {
		return sa > sb
	}
	return standards.DeriveALPS(a.ALPSEvidence()) > standards.DeriveALPS(b.ALPSEvidence())
}

func betterALPS(a, b standards.Observations) bool {
	aa, ab := standards.DeriveALPS(a.ALPSEvidence()), standards.DeriveALPS(b.ALPSEvidence())
	if aa != ab {
		return aa > ab
	}
	return standards.DeriveSLSA(a.SLSAEvidence()) > standards.DeriveSLSA(b.SLSAEvidence())
}

// processEnv reads one CI marker variable from the process environment at call
// time, so t.Setenv is observed.
func processEnv(k string) string { return os.Getenv(k) }

// ciFromEnv names the CI platform from the variables each one sets on every
// job. It only selects which steps apply; it never raises a ceiling.
func ciFromEnv(getenv func(string) string) string {
	switch {
	case getenv("GITHUB_ACTIONS") == envTrue:
		return standards.CIGitHub
	case getenv("GITLAB_CI") == envTrue:
		return standards.CIGitLab
	case getenv("BUILDKITE") == envTrue:
		return standards.CIBuildkite
	case getenv("CIRCLECI") == envTrue:
		return standards.CICircleCI
	case getenv("KUBERNETES_SERVICE_HOST") != "":
		return standards.CIKubernetes
	}
	return ""
}

// runPrincipal is who made one signature: a certificate's own SANs and
// issuer; for the run's single certificate-less signature, the
// server-confirmed agent or workflow identity; otherwise a key. The run's
// identity never overrides what a certificate says.
func runPrincipal(s *options.RunSummary, leaf standards.Leaf, hasLeaf, runSigner bool) string {
	switch {
	case hasLeaf:
		return leaf.Principal
	case !runSigner:
		return standards.PrincipalKey
	case s.AgentPrincipal != "":
		return standards.PrincipalAgent
	case s.WorkflowIdentity:
		return standards.PrincipalWorkflow
	case s.Signer != "" && !strings.Contains(s.Signer, "fulcio"):
		return standards.PrincipalKey
	}
	return standards.PrincipalUnknown
}

// envTrue is the value CI systems set boolean environment variables to.
const envTrue = "true"

// envelopeFacts is what one signature on the signed collection's envelope
// shows: that it exists, whether it carries a timestamp, and its signing leaf.
type envelopeFacts struct {
	signed, timestamped, hasLeaf bool
	leaf                         standards.Leaf
	// cert and intermediates are this signature's own leaf and chain, for
	// the anchor check. cert is nil when the signature carries none or it
	// does not parse.
	cert          *x509.Certificate
	intermediates []*x509.Certificate
	// runSigner: this signature is the run's own, so the run's confirmed
	// identity applies to it (set by runObservations).
	runSigner bool
}

// signedCollectionFacts reads the collection result (empty AttestorName); the
// per-attestor sidecar results are not the collection that was signed. It
// returns one entry per signature, and one unsigned entry when the collection
// carries none (or there is no collection).
func signedCollectionFacts(results []workflow.RunResult) []envelopeFacts {
	for _, r := range results {
		if r.AttestorName != "" {
			continue
		}
		var out []envelopeFacts
		for _, sig := range r.SignedEnvelope.Signatures {
			out = append(out, signatureFacts(sig))
		}
		if len(out) > 0 {
			return out
		}
		break
	}
	return []envelopeFacts{{}}
}

// signatureFacts is what one signature shows: its timestamp, and its own
// leaf and intermediates (an unparseable certificate is no certificate).
func signatureFacts(sig dsse.Signature) envelopeFacts {
	f := envelopeFacts{signed: true, timestamped: len(sig.Timestamps) > 0}
	if len(sig.Certificate) == 0 {
		return f
	}
	f.leaf, f.hasLeaf = standards.LeafFromPEM(sig.Certificate)
	if c, err := cryptoutil.TryParseCertificate(sig.Certificate); err == nil {
		f.cert = c
	}
	for _, ib := range sig.Intermediates {
		if c, err := cryptoutil.TryParseCertificate(ib); err == nil {
			f.intermediates = append(f.intermediates, c)
		}
	}
	return f
}

// verifyObservations reads the same facts from what `cilock verify` actually
// verified, never from this machine's environment: each passed collection's
// signature-checked functionaries, the TSA-verified timestamps of that same
// functionary's key, and the collection's attestation types. It returns the
// observation supporting the highest SLSA ceiling and the one supporting the
// highest ALPS ceiling, which may come from different collections or signers.
// anchor is the pinned platform root (platformAnchorRoots); nil means no
// anchor, and then no signature counts as platform issued.
func verifyObservations(results map[string]policy.StepResult, anchor []*x509.Certificate) (slsa, alps standards.Observations, ok bool) {
	return verifyObservationsWith(results, anchor, nil)
}

func verifyObservationsWith(results map[string]policy.StepResult, anchor []*x509.Certificate, bc *boundaryContext) (slsa, alps standards.Observations, ok bool) {
	var cands []standards.Observations
	steps := make([]string, 0, len(results))
	for step := range results {
		steps = append(steps, step)
	}
	sort.Strings(steps) // deterministic choice among equal ceilings
	for _, step := range steps {
		for _, pc := range results[step].Passed {
			cands = append(cands, passedCollectionObservations(pc, anchor, bc)...)
		}
	}
	if len(cands) == 0 {
		return slsa, alps, false
	}
	slsa, alps = bestPerStandard(cands)
	return slsa, alps, true
}

// passedCollectionObservations is one observation per verified functionary:
// its own principal and leaf, timestamped only when a verified timestamp
// covers that functionary's key. A collection with no functionary to name is
// a key-signed observation with no timestamp attributed to it. A leaf counts
// as platform issued only when THAT leaf chains to the anchor; another
// signer's chain, the policy's root ids and the run summary never lend it.
// With boundary evidence (bc), each x509 functionary also carries its ALPS 2
// boundary verdict.
func passedCollectionObservations(pc policy.PassedCollection, anchor []*x509.Certificate, bc *boundaryContext) []standards.Observations {
	base := standards.Observations{Signed: true, Principal: standards.PrincipalKey}
	if coll, err := pc.HydratedCollection(); err == nil {
		for _, a := range coll.Attestations {
			if strings.HasPrefix(a.Type, slsaProvenancePrefix) {
				base.Provenance = true
			}
		}
	}
	var out []standards.Observations
	for _, v := range pc.Collection.ValidFunctionaries {
		o := base
		var times []time.Time
		if kid, err := v.KeyID(); err == nil {
			times = pc.Collection.VerifiedTimestampsByKeyID[kid]
		}
		o.Timestamped = len(times) > 0
		if x, isX509 := v.(*cryptoutil.X509Verifier); isX509 {
			leaf := standards.LeafFromCertificate(x.Certificate())
			o.HostedRunner = standards.IsProviderHostedRunner(leaf.RunnerEnvironment)
			o.TrustedBuilder = leaf.IsTrustedBuilder()
			o.CIPlatform = leaf.CI
			var rep *standards.BoundaryReport
			if bc.judges() {
				rep = bc.report(x, times, pc.Collection.Reference, pc.Collection.Statement.Subject)
			}
			// The ALPS facts are boundaryjudge's, the code the platform's
			// attestation page derives its level with.
			boundaryjudge.Observe(&o, x, times, anchor, rep)
		}
		o.CI = o.CIPlatform != "" || o.Principal == standards.PrincipalWorkflow
		out = append(out, o)
	}
	if len(out) == 0 {
		out = append(out, base)
	}
	return out
}

// platformAnchorRoots is the self-signed roots of the pinned discovery bundle
// (options.VerifyOptions.PlatformAnchorPEM). Anything unparseable, and an
// empty bundle, is no anchor: the ceiling then stays at ALPS-0.
func platformAnchorRoots(bundle []byte) []*x509.Certificate {
	if len(bundle) == 0 {
		return nil
	}
	roots, _, err := splitPEMCertsBySelfSigned(bundle)
	if err != nil {
		return nil
	}
	return roots
}

// chainsToAnchor reports whether the verified leaf chains to one of the
// anchor roots, through the intermediates it was verified with, at the
// verifier's trusted time and for code signing (the same check the policy
// applies per root, attestation/policy/constraints.go).
func chainsToAnchor(x *cryptoutil.X509Verifier, anchor []*x509.Certificate) bool {
	return boundaryjudge.ChainsToAnchor(x, anchor)
}

// verifyGuidance is the ceiling and next steps for the evidence a passing
// `cilock verify` actually verified, or nil when nothing passed. The VSA this
// verify emits carries no verifiedLevels, and this guidance keeps it that way:
// both standards report `verified_level: null`.
func verifyGuidance(results map[string]policy.StepResult, anchor []*x509.Certificate) *standards.Guidance {
	return verifyGuidanceWith(results, anchor, nil)
}

func verifyGuidanceWith(results map[string]policy.StepResult, anchor []*x509.Certificate, bc *boundaryContext) *standards.Guidance {
	so, ao, ok := verifyObservationsWith(results, anchor, bc)
	if !ok {
		return nil
	}
	audience := standards.AudienceHuman
	if detectInvokingAgent() {
		audience = standards.AudienceAgent
	}
	return standards.ComputeSplit(so, ao, standards.ScopeVerify, audience)
}
