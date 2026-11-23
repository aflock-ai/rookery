// jade:ring local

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

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// SubjectFrom, from the attacker's side: a scan collection counts only when
// the program digest IT recorded is the `jade` product of a build signed by
// the build functionary, from a commit the caller answers reachable from main.
// The same vectors are the Lean model's (SubjectFrom.lean).

const (
	sfRunType   = "https://test.subjectfrom/run/v0.1"
	sfGitType   = "https://aflock.ai/attestations/git/v0.1"
	sfBuildName = "fleet-build"
	sfCommit    = "5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f"
	sfTrusted   = "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a"
	sfCandidate = "8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b"
	sfRoot      = "9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c"
	sfRoot2     = "9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d"
	sfMain      = "1111111111111111111111111111111111111111"
	sfBranch    = "2222222222222222222222222222222222222222"
)

const sfRego = `package sfscan
deny[msg] {
	input.exitcode != 0
	msg := "the scan failed"
}
`

// sfScan signs a scan collection that ran the program with digest prog and
// exited exit.
func sfScan(t *testing.T, f *invFixture, ref, prog string, exit int) source.CollectionEnvelope {
	t.Helper()
	body := fmt.Sprintf(`{"exitcode":%d,"program":{"digest":{"sha256":%q}}}`, exit, prog)
	return invCollection(t, f, ref, "scan", []string{sfCommit}, map[string]string{sfRunType: body}, nil)
}

// sfBuild signs a build collection named name, subject root, producing prods,
// from git commit commit.
func sfBuild(t *testing.T, f *invFixture, ref, name, root, commit string, prods map[string]string) source.CollectionEnvelope {
	t.Helper()
	chainRegisterOnce.Do(func() {
		attestation.RegisterAttestation(chainType, chainType, attestation.PostProductRunType,
			func() attestation.Attestor { return &chainAttestor{} })
	})
	a := chainAttestor{Mats: nil, Prods: map[string]attestation.Product{}, Root: root}
	for p, d := range prods {
		a.Prods[p] = attestation.Product{Digest: sha(d)}
	}
	body, err := json.Marshal(a)
	require.NoError(t, err)
	return invCollection(t, f, ref, name, []string{root}, map[string]string{
		chainType: string(body),
		sfGitType: fmt.Sprintf(`{"commithash":%q}`, commit),
	}, nil)
}

func sfPolicy(scanner, builder *invFixture) Policy {
	keys := scanner.publicKeys()
	for k, v := range builder.publicKeys() {
		keys[k] = v
	}
	return Policy{Expires: metav1.Time{Time: time.Now().Add(time.Hour)}, PublicKeys: keys,
		Steps: map[string]Step{"scan": {Name: "scan", Functionaries: []Functionary{scanner.functionary()},
			Attestations: []Attestation{{Type: sfRunType, RegoPolicies: []RegoPolicy{{Name: "sf", Module: []byte(sfRego)}}}}}},
		ExternalAttestations: map[string]ExternalAttestation{"main-build": {
			Name: "main-build", PredicateType: attestation.CollectionType, Required: true,
			Functionaries: []Functionary{builder.functionary()},
			SubjectFrom: &SubjectFrom{Step: "scan", Attestation: sfRunType, Path: "program.digest.sha256",
				Collection: sfBuildName, Product: "jade"},
		}},
	}
}

// lyingFinder answers every producer lookup with seeds, as an index whose
// unsigned projection lies would: the engine must judge what it then finds.
type lyingFinder struct {
	*source.VerifiedSource
	seeds []string
	err   error
}

func (l lyingFinder) ProducerSubjects(context.Context, string, []source.ProducerLeaf) ([]string, error) {
	return l.seeds, l.err
}

type sfRun struct {
	corpus    []source.CollectionEnvelope
	reachable map[string]bool
	reachErr  error
	noReach   bool
	lie       *lyingFinder
	// extra verifiers the source accepts signatures from (not functionaries)
	extra []*invFixture
	// buildRego replaces the external's rego
	buildRego []RegoPolicy
}

func sfVerify(t *testing.T, scanner, builder *invFixture, r sfRun) (bool, map[string]StepResult, map[string]ExternalResult, error) {
	t.Helper()
	mem := source.NewMemorySource()
	for _, e := range r.corpus {
		require.NoError(t, mem.LoadEnvelope(e.Reference, e.Envelope))
	}
	verifiers := make([]cryptoutil.Verifier, 0, 2+len(r.extra))
	verifiers = append(verifiers, scanner.verifier, builder.verifier)
	for _, f := range r.extra {
		verifiers = append(verifiers, f.verifier)
	}
	vs := source.NewVerifiedSource(mem, dsse.VerifyWithVerifiers(verifiers...))
	var src source.VerifiedSourcer = vs
	if r.lie != nil {
		r.lie.VerifiedSource = vs
		src = *r.lie
	}
	opts := []VerifyOption{WithVerifiedSource(src), WithSubjectDigests([]string{sfCommit})}
	if !r.noReach {
		opts = append(opts, WithReachableFromMain(func(_ context.Context, commit string) (bool, error) {
			return r.reachable[commit], r.reachErr
		}))
	}
	pol := sfPolicy(scanner, builder)
	if r.buildRego != nil {
		e := pol.ExternalAttestations["main-build"]
		e.RegoPolicies = r.buildRego
		pol.ExternalAttestations["main-build"] = e
	}
	return pol.VerifyWithExternals(context.Background(), opts...)
}

func refs(cs []PassedCollection) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.Collection.Reference)
	}
	return out
}

func TestSubjectFromAdmitsAScanRunByAMainBuild(t *testing.T) {
	scanner, builder := newInvFixture(t), newInvFixture(t)
	pass, steps, exts, err := sfVerify(t, scanner, builder, sfRun{
		corpus:    []source.CollectionEnvelope{sfScan(t, scanner, "scan-1", sfTrusted, 0), sfBuild(t, builder, "build-1", sfBuildName, sfRoot, sfMain, map[string]string{"jade": sfTrusted})},
		reachable: map[string]bool{sfMain: true},
	})
	require.NoError(t, err)
	assert.True(t, pass, "steps %+v externals %+v", steps, exts)
	assert.Equal(t, []string{"scan-1"}, refs(steps["scan"].Passed))
	assert.Equal(t, []SubjectFromAdmission{{Collection: "scan-1", Subject: sfTrusted, Candidate: "build-1", Commit: sfMain}}, exts["main-build"].Admitted)
}

// The mix a once-per-release external would pass: a clean scan by the
// candidate's own program and a failing scan by the trusted one. Each must
// stand on its own: the clean one has no build, the trusted one failed.
func TestSubjectFromRefusesACleanUntrustedScanBesideAFailedTrustedOne(t *testing.T) {
	scanner, builder := newInvFixture(t), newInvFixture(t)
	pass, steps, _, err := sfVerify(t, scanner, builder, sfRun{
		corpus: []source.CollectionEnvelope{
			sfScan(t, scanner, "scan-clean", sfCandidate, 0),
			sfScan(t, scanner, "scan-dirty", sfTrusted, 1),
			sfBuild(t, builder, "build-1", sfBuildName, sfRoot, sfMain, map[string]string{"jade": sfTrusted}),
		},
		reachable: map[string]bool{sfMain: true},
	})
	require.NoError(t, err)
	assert.False(t, pass)
	assert.Empty(t, steps["scan"].Passed)
	var unmatched ErrSubjectFromUnmatched
	found := false
	for _, r := range steps["scan"].Rejected {
		if r.Collection.Reference == "scan-clean" {
			found = errors.As(r.Reason, &unmatched)
		}
	}
	assert.True(t, found, "the clean scan must be rejected for having no build: %+v", steps["scan"].Rejected)
}

// Every way a candidate build can fail the external, each alone.
func TestSubjectFromRefusesEachUntrustedBuild(t *testing.T) {
	scanner, builder, other := newInvFixture(t), newInvFixture(t), newInvFixture(t)
	scan := sfScan(t, scanner, "scan-1", sfTrusted, 0)
	good := sfBuild(t, builder, "build-1", sfBuildName, sfRoot, sfMain, map[string]string{"jade": sfTrusted})
	cases := map[string]sfRun{
		"signed by an unknown key": {corpus: []source.CollectionEnvelope{scan,
			sfBuild(t, other, "build-x", sfBuildName, sfRoot, sfMain, map[string]string{"jade": sfTrusted})}},
		// The signature verifies; the signer is not the external's functionary.
		"signed by a verifiable non-functionary": {extra: []*invFixture{other}, corpus: []source.CollectionEnvelope{scan,
			sfBuild(t, other, "build-x", sfBuildName, sfRoot, sfMain, map[string]string{"jade": sfTrusted})}},
		"denied by the external's rego": {corpus: []source.CollectionEnvelope{scan, good},
			buildRego: []RegoPolicy{{Name: "deny", Module: []byte("package sfbuild\ndeny[msg] {\n\tinput.name == \"" + sfBuildName + "\"\n\tmsg := \"no\"\n}\n")}}},
		"another workflow's collection": {corpus: []source.CollectionEnvelope{scan,
			sfBuild(t, builder, "build-x", "other-build", sfRoot, sfMain, map[string]string{"jade": sfTrusted})},
			lie: &lyingFinder{seeds: []string{"sha256:" + sfRoot}}},
		"the digest is an auxiliary product": {corpus: []source.CollectionEnvelope{scan,
			sfBuild(t, builder, "build-x", sfBuildName, sfRoot, sfMain, map[string]string{"jade": sfCandidate, "jade.debug": sfTrusted})},
			lie: &lyingFinder{seeds: []string{"sha256:" + sfRoot}}},
		"the build's subject is another digest": {corpus: []source.CollectionEnvelope{scan,
			sfBuild(t, builder, "build-x", sfBuildName, sfRoot2, sfMain, map[string]string{"jade": sfTrusted})},
			lie: &lyingFinder{seeds: []string{"sha256:" + sfRoot}}},
		"a commit not reachable from main": {corpus: []source.CollectionEnvelope{scan,
			sfBuild(t, builder, "build-x", sfBuildName, sfRoot, sfBranch, map[string]string{"jade": sfTrusted})}},
		"no build at all": {corpus: []source.CollectionEnvelope{scan}},
	}
	for name, r := range cases {
		t.Run(name, func(t *testing.T) {
			r.reachable = map[string]bool{sfMain: true}
			pass, steps, exts, err := sfVerify(t, scanner, builder, r)
			require.NoError(t, err)
			assert.False(t, pass)
			assert.Empty(t, steps["scan"].Passed)
			assert.Empty(t, exts["main-build"].Passed)
		})
	}
}

// A question the engine cannot answer is a refusal, never a verdict.
func TestSubjectFromRefusesWhenItCannotAnswer(t *testing.T) {
	scanner, builder := newInvFixture(t), newInvFixture(t)
	corpus := []source.CollectionEnvelope{sfScan(t, scanner, "scan-1", sfTrusted, 0),
		sfBuild(t, builder, "build-1", sfBuildName, sfRoot, sfMain, map[string]string{"jade": sfTrusted})}
	cases := map[string]sfRun{
		"no reachability answer":   {corpus: corpus, noReach: true},
		"reachability errs":        {corpus: corpus, reachErr: errors.New("object store down")},
		"the producer lookup errs": {corpus: corpus, lie: &lyingFinder{err: errors.New("index down")}},
	}
	for name, r := range cases {
		t.Run(name, func(t *testing.T) {
			pass, _, _, err := sfVerify(t, scanner, builder, r)
			assert.False(t, pass)
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrEvidenceUnavailable), "%v", err)
			assert.True(t, NoVerdict(err))
		})
	}
}

func TestSubjectFromValidate(t *testing.T) {
	scanner, builder := newInvFixture(t), newInvFixture(t)
	require.NoError(t, sfPolicy(scanner, builder).Validate())
	mut := map[string]func(p *Policy){
		"optional": func(p *Policy) {
			e := p.ExternalAttestations["main-build"]
			e.Required = false
			p.ExternalAttestations["main-build"] = e
		},
		"commit subject": func(p *Policy) {
			e := p.ExternalAttestations["main-build"]
			e.CommitSubject = "https://pushgate.dev/v0.1/commithash:"
			p.ExternalAttestations["main-build"] = e
		},
		"not a collection": func(p *Policy) {
			e := p.ExternalAttestations["main-build"]
			e.PredicateType = "https://slsa.dev/provenance/v1"
			p.ExternalAttestations["main-build"] = e
		},
		"unknown step":        func(p *Policy) { p.ExternalAttestations["main-build"].SubjectFrom.Step = "nope" },
		"unknown attestation": func(p *Policy) { p.ExternalAttestations["main-build"].SubjectFrom.Attestation = "x" },
		"undotted path":       func(p *Policy) { p.ExternalAttestations["main-build"].SubjectFrom.Path = "program" },
		"empty path segment":  func(p *Policy) { p.ExternalAttestations["main-build"].SubjectFrom.Path = "program..sha256" },
		"no product":          func(p *Policy) { p.ExternalAttestations["main-build"].SubjectFrom.Product = "" },
		"no collection":       func(p *Policy) { p.ExternalAttestations["main-build"].SubjectFrom.Collection = "" },
		"read by externalFrom": func(p *Policy) {
			p.Steps["other"] = Step{Name: "other", ExternalFrom: []string{"main-build"}, Attestations: []Attestation{{Type: sfRunType}}}
		},
		"step read by attestationsFrom": func(p *Policy) {
			p.Steps["other"] = Step{Name: "other", AttestationsFrom: []string{"scan"}, Attestations: []Attestation{{Type: sfRunType}}}
		},
		"step read by artifactsFrom": func(p *Policy) {
			p.Steps["other"] = Step{Name: "other", ArtifactsFrom: []string{"scan"}, Attestations: []Attestation{{Type: sfRunType}}}
		},
	}
	for name, m := range mut {
		t.Run(name, func(t *testing.T) {
			p := sfPolicy(scanner, builder)
			sf := *p.ExternalAttestations["main-build"].SubjectFrom
			e := p.ExternalAttestations["main-build"]
			e.SubjectFrom = &sf
			p.ExternalAttestations["main-build"] = e
			m(&p)
			err := p.Validate()
			require.Error(t, err)
			assert.True(t, strings.Contains(err.Error(), "subjectFrom") || strings.Contains(err.Error(), "commitSubject"), "%v", err)
		})
	}
}

// A policy with a SubjectFrom external never stops a step at its first pass.
func TestSubjectFromDisablesLazySatisfaction(t *testing.T) {
	scanner, builder := newInvFixture(t), newInvFixture(t)
	vo := &verifyOptions{lazyStepSatisfaction: true, verifiedSource: &lazySource{}}
	plain := sfPolicy(scanner, builder)
	plain.ExternalAttestations = nil
	require.True(t, plain.lazyWitnessEligible(vo), "the same policy without subjectFrom must be lazy-eligible")
	assert.False(t, sfPolicy(scanner, builder).lazyWitnessEligible(vo))
}
