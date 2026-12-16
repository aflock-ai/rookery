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
	"github.com/aflock-ai/rookery/attestation/fileinventory"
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
	served    map[string]bool
	servedErr error
	// servedErrFor, when it names a sha, is the hook's error for that sha
	servedErrFor map[string]error
	noServed     bool
	lie          *lyingFinder
	// extra verifiers the source accepts signatures from (not functionaries)
	extra []*invFixture
	// buildRego replaces the external's rego
	buildRego []RegoPolicy
	// edit changes the policy before the verify
	edit func(*Policy)
	// opts are added to the verify's options
	opts []VerifyOption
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
	if !r.noServed {
		opts = append(opts, WithServedMain(func(_ context.Context, sha string) (bool, error) {
			if err, ok := r.servedErrFor[sha]; ok {
				return false, err
			}
			return r.served[sha], r.servedErr
		}))
	}
	if !r.noReach {
		opts = append(opts, WithReachableFromMain(func(_ context.Context, commit string) (bool, error) {
			return r.reachable[commit], r.reachErr
		}))
	}
	opts = append(opts, r.opts...)
	pol := sfPolicy(scanner, builder)
	if r.buildRego != nil {
		e := pol.ExternalAttestations["main-build"]
		e.RegoPolicies = r.buildRego
		pol.ExternalAttestations["main-build"] = e
	}
	if r.edit != nil {
		r.edit(&pol)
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

// sfScanBase is sfScan whose run attestation also records base, the field a
// rego over input.collection reads.
func sfScanBase(t *testing.T, f *invFixture, ref, prog, base string) source.CollectionEnvelope {
	t.Helper()
	body := fmt.Sprintf(`{"exitcode":0,"base":%q,"program":{"digest":{"sha256":%q}}}`, base, prog)
	return invCollection(t, f, ref, "scan", []string{sfCommit}, map[string]string{sfRunType: body}, nil)
}

// sfBaseRego admits a build only for a collection whose run recorded base
// "bound": rule 2's shape, a check on the collection the build vouches for.
var sfBaseRego = []RegoPolicy{{Name: "base", Module: []byte(`package sfbase
deny[msg] {
	not input.collection.attestations["` + sfRunType + `"].base == "bound"
	msg := "the collection's base is not bound"
}
`)}}

// The external's rego sees the collection it is asked about, so a check on
// the scan cannot be met by one collection and the build by another: a
// trusted scan with an unbound base beside a bound scan with no build fails,
// and the trusted scan with a bound base passes.
func TestSubjectFromRegoReadsTheCollectionItVouchesFor(t *testing.T) {
	scanner, builder := newInvFixture(t), newInvFixture(t)
	build := sfBuild(t, builder, "build-1", sfBuildName, sfRoot, sfMain, map[string]string{"jade": sfTrusted})
	pass, steps, _, err := sfVerify(t, scanner, builder, sfRun{buildRego: sfBaseRego, reachable: map[string]bool{sfMain: true},
		corpus: []source.CollectionEnvelope{sfScanBase(t, scanner, "scan-trusted", sfTrusted, "unbound"), sfScanBase(t, scanner, "scan-bound", sfCandidate, "bound"), build}})
	require.NoError(t, err)
	assert.False(t, pass)
	assert.Empty(t, steps["scan"].Passed)

	// Two scans by the same trusted program, one bound and one not: the rego
	// is asked about each, so its answer is not shared through the digest.
	pass, steps, _, err = sfVerify(t, scanner, builder, sfRun{buildRego: sfBaseRego, reachable: map[string]bool{sfMain: true},
		corpus: []source.CollectionEnvelope{sfScanBase(t, scanner, "scan-a-unbound", sfTrusted, "unbound"), sfScanBase(t, scanner, "scan-b-bound", sfTrusted, "bound"), build}})
	require.NoError(t, err)
	assert.True(t, pass)
	assert.Equal(t, []string{"scan-b-bound"}, refs(steps["scan"].Passed))

	pass, steps, exts, err := sfVerify(t, scanner, builder, sfRun{buildRego: sfBaseRego, reachable: map[string]bool{sfMain: true},
		corpus: []source.CollectionEnvelope{sfScanBase(t, scanner, "scan-trusted", sfTrusted, "bound"), build}})
	require.NoError(t, err)
	assert.True(t, pass, "steps %+v", steps)
	assert.Equal(t, []string{"scan-trusted"}, refs(steps["scan"].Passed))
	assert.Len(t, exts["main-build"].Admitted, 1)
}

// Two externals on one step judge the same collections, whatever their
// names: a collection one of them refuses is rejected, and the other's
// Admitted does not list it, in either name order.
func TestSubjectFromExternalsAreIndependentOfNameOrder(t *testing.T) {
	scanner, builder := newInvFixture(t), newInvFixture(t)
	corpus := []source.CollectionEnvelope{sfScanBase(t, scanner, "scan-1", sfTrusted, "unbound"),
		sfBuild(t, builder, "build-1", sfBuildName, sfRoot, sfMain, map[string]string{"jade": sfTrusted})}
	for _, strictName := range []string{"a-strict", "z-strict"} {
		t.Run(strictName, func(t *testing.T) {
			lenient := "m-lenient"
			pass, steps, exts, err := sfVerify(t, scanner, builder, sfRun{corpus: corpus, reachable: map[string]bool{sfMain: true},
				edit: func(p *Policy) {
					base := p.ExternalAttestations["main-build"]
					delete(p.ExternalAttestations, "main-build")
					strict := base
					sf := *base.SubjectFrom
					strict.SubjectFrom, strict.Name, strict.RegoPolicies = &sf, strictName, sfBaseRego
					lax := base
					sf2 := *base.SubjectFrom
					lax.SubjectFrom, lax.Name = &sf2, lenient
					p.ExternalAttestations[strictName], p.ExternalAttestations[lenient] = strict, lax
				}})
			require.NoError(t, err)
			assert.False(t, pass)
			assert.Empty(t, steps["scan"].Passed)
			assert.Empty(t, exts[lenient].Admitted, "the lenient external must not record a collection the strict one rejected")
			assert.Empty(t, exts[lenient].Passed)
			require.Len(t, steps["scan"].Rejected, 1)
			var unmatched ErrSubjectFromUnmatched
			require.True(t, errors.As(steps["scan"].Rejected[0].Reason, &unmatched))
			assert.Equal(t, strictName, unmatched.External)
		})
	}
}

// A build that publishes its product list detached, where the lookup cannot
// return it, is unread evidence: a refusal, never a verdict.
func TestSubjectFromRefusesAnUnreadableDetachedInventory(t *testing.T) {
	scanner, builder := newInvFixture(t), newInvFixture(t)
	ref, _, err := fileinventory.Encode("product", "walk", []fileinventory.Entry{{Path: "jade", FileDigest: sfTrusted}})
	require.NoError(t, err)
	pred, err := json.Marshal(map[string]any{"merkleRoot": sfRoot, "treeSize": 1, "hashAlgorithm": "sha256", "construction": "RFC6962", "inventory": ref})
	require.NoError(t, err)
	build := invCollection(t, builder, "build-detached", sfBuildName, []string{sfRoot}, map[string]string{
		"https://aflock.ai/attestations/product/v0.3": string(pred),
		sfGitType: fmt.Sprintf(`{"commithash":%q}`, sfMain),
	}, nil)
	pass, _, _, err := sfVerify(t, scanner, builder, sfRun{corpus: []source.CollectionEnvelope{sfScan(t, scanner, "scan-1", sfTrusted, 0), build},
		reachable: map[string]bool{sfMain: true}, lie: &lyingFinder{seeds: []string{"sha256:" + sfRoot}}})
	assert.False(t, pass)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrEvidenceUnavailable), "%v", err)
	assert.True(t, errors.Is(err, attestation.ErrInventoryNotResolved), "%v", err)
	assert.True(t, NoVerdict(err))
}

// Every build that admits a surviving collection is named in the external's
// result, and a build the rego refused for a collection is recorded as refused.
func TestSubjectFromNamesEveryAdmittingBuild(t *testing.T) {
	scanner, builder := newInvFixture(t), newInvFixture(t)
	pass, _, exts, err := sfVerify(t, scanner, builder, sfRun{reachable: map[string]bool{sfMain: true},
		corpus: []source.CollectionEnvelope{sfScan(t, scanner, "scan-1", sfTrusted, 0),
			sfBuild(t, builder, "build-1", sfBuildName, sfRoot, sfMain, map[string]string{"jade": sfTrusted}),
			sfBuild(t, builder, "build-2", sfBuildName, sfRoot2, sfMain, map[string]string{"jade": sfTrusted})}})
	require.NoError(t, err)
	require.True(t, pass)
	got := make([]string, 0, len(exts["main-build"].Passed))
	for _, p := range exts["main-build"].Passed {
		got = append(got, p.Envelope.Reference)
	}
	assert.Equal(t, []string{"build-1", "build-2"}, got)

	pass, _, exts, err = sfVerify(t, scanner, builder, sfRun{buildRego: sfBaseRego, reachable: map[string]bool{sfMain: true},
		corpus: []source.CollectionEnvelope{sfScanBase(t, scanner, "scan-1", sfTrusted, "unbound"),
			sfBuild(t, builder, "build-1", sfBuildName, sfRoot, sfMain, map[string]string{"jade": sfTrusted})}})
	require.NoError(t, err)
	assert.False(t, pass)
	require.Len(t, exts["main-build"].Rejected, 1)
	assert.Equal(t, "build-1", exts["main-build"].Rejected[0].Envelope.Reference)
}

const (
	sfServedMain = "3333333333333333333333333333333333333333"
	sfStaleMain  = "4444444444444444444444444444444444444444"
)

// sfScanMain is a scan whose run records the main it ran against at scope.main.
func sfScanMain(t *testing.T, f *invFixture, ref, main string) source.CollectionEnvelope {
	t.Helper()
	body := fmt.Sprintf(`{"exitcode":0,"scope":{"main":%q},"program":{"digest":{"sha256":%q}}}`, main, sfTrusted)
	return invCollection(t, f, ref, "scan", []string{sfCommit}, map[string]string{sfRunType: body}, nil)
}

var sfServedRego = []RegoPolicy{{Name: "served", Module: []byte(`package sfserved
deny[msg] {
	not input.servedMain.served == true
	msg := "the scan's main is not one the verifier served"
}
`)}}

func sfServedPolicy(p *Policy) {
	e := p.ExternalAttestations["main-build"]
	sf := *e.SubjectFrom
	sf.ServedMain = &EvidencePath{Attestation: sfRunType, Path: "scope.main"}
	e.SubjectFrom, e.RegoPolicies = &sf, sfServedRego
	p.ExternalAttestations["main-build"] = e
}

// The verifier's served-main answer reaches the external's rego for the
// collection's own main, and the rego decides on it.
func TestSubjectFromServedMainReachesTheRego(t *testing.T) {
	scanner, builder := newInvFixture(t), newInvFixture(t)
	build := sfBuild(t, builder, "build-1", sfBuildName, sfRoot, sfMain, map[string]string{"jade": sfTrusted})
	run := func(main string, served map[string]bool) (bool, map[string]StepResult) {
		pass, steps, _, err := sfVerify(t, scanner, builder, sfRun{edit: sfServedPolicy, served: served, reachable: map[string]bool{sfMain: true},
			corpus: []source.CollectionEnvelope{sfScanMain(t, scanner, "scan-1", main), build}})
		require.NoError(t, err)
		return pass, steps
	}
	pass, steps := run(sfServedMain, map[string]bool{sfServedMain: true})
	assert.True(t, pass, "steps %+v", steps)
	pass, _ = run(sfStaleMain, map[string]bool{sfServedMain: true})
	assert.False(t, pass, "a main the verifier did not serve")
	pass, _ = run("main", map[string]bool{"main": true})
	assert.False(t, pass, "a main that is not a commit is never asked about and never served")
}

func TestSubjectFromServedMainRefusesWhenItCannotAnswer(t *testing.T) {
	scanner, builder := newInvFixture(t), newInvFixture(t)
	corpus := []source.CollectionEnvelope{sfScanMain(t, scanner, "scan-1", sfServedMain),
		sfBuild(t, builder, "build-1", sfBuildName, sfRoot, sfMain, map[string]string{"jade": sfTrusted})}
	for name, r := range map[string]sfRun{
		"no served-main answer": {corpus: corpus, noServed: true},
		"served-main errs":      {corpus: corpus, servedErr: errors.New("ledger down")},
	} {
		t.Run(name, func(t *testing.T) {
			r.edit, r.reachable = sfServedPolicy, map[string]bool{sfMain: true}
			pass, _, _, err := sfVerify(t, scanner, builder, r)
			assert.False(t, pass)
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrEvidenceUnavailable), "%v", err)
		})
	}
}

func TestSubjectFromServedMainValidate(t *testing.T) {
	scanner, builder := newInvFixture(t), newInvFixture(t)
	p := sfPolicy(scanner, builder)
	sfServedPolicy(&p)
	require.NoError(t, p.Validate())
	for name, m := range map[string]func(e *ExternalAttestation){
		"no rego reads it":    func(e *ExternalAttestation) { e.RegoPolicies = nil },
		"undotted path":       func(e *ExternalAttestation) { e.SubjectFrom.ServedMain.Path = "main" },
		"unrequired attestor": func(e *ExternalAttestation) { e.SubjectFrom.ServedMain.Attestation = "x" },
	} {
		t.Run(name, func(t *testing.T) {
			p := sfPolicy(scanner, builder)
			sfServedPolicy(&p)
			e := p.ExternalAttestations["main-build"]
			sf := *e.SubjectFrom
			sm := *sf.ServedMain
			sf.ServedMain = &sm
			e.SubjectFrom = &sf
			m(&e)
			p.ExternalAttestations["main-build"] = e
			err := p.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "servedMain")
		})
	}
}

// sfScanMains is a scan whose run records two mains, at scope.main and
// scope.other.
func sfScanMains(t *testing.T, f *invFixture, ref, main, other string) source.CollectionEnvelope {
	t.Helper()
	body := fmt.Sprintf(`{"exitcode":0,"scope":{"main":%q,"other":%q},"program":{"digest":{"sha256":%q}}}`, main, other, sfTrusted)
	return invCollection(t, f, ref, "scan", []string{sfCommit}, map[string]string{sfRunType: body}, nil)
}

// The served-main question belongs to the external that declares it, at its
// own path: two externals on one step read two mains of the same scan, and a
// hook that cannot answer for one of them refuses only through the external
// that reads it (SubjectFrom.lean, served_asked_per_external).
func TestSubjectFromServedMainIsAskedPerExternal(t *testing.T) {
	scanner, builder := newInvFixture(t), newInvFixture(t)
	corpus := []source.CollectionEnvelope{sfScanMains(t, scanner, "scan-1", sfServedMain, sfStaleMain),
		sfBuild(t, builder, "build-1", sfBuildName, sfRoot, sfMain, map[string]string{"jade": sfTrusted})}
	second := func(path string) func(*Policy) {
		return func(p *Policy) {
			sfServedPolicy(p)
			ext := p.ExternalAttestations["main-build"]
			sf := *ext.SubjectFrom
			sf.ServedMain = nil
			ext.RegoPolicies = nil
			if path != "" {
				sf.ServedMain = &EvidencePath{Attestation: sfRunType, Path: path}
				ext.RegoPolicies = sfServedRego
			}
			ext.Name, ext.SubjectFrom = "second-build", &sf
			p.ExternalAttestations["second-build"] = ext
		}
	}
	run := func(path, erring string) (bool, error) {
		pass, _, _, err := sfVerify(t, scanner, builder, sfRun{corpus: corpus, edit: second(path),
			served: map[string]bool{sfServedMain: true, sfStaleMain: true}, servedErrFor: map[string]error{erring: errors.New("cannot read")},
			reachable: map[string]bool{sfMain: true}})
		return pass, err
	}
	// main-build reads scope.main (sfServedMain); second-build reads path.
	for name, erring := range map[string]string{"second-build's main errs": sfStaleMain, "main-build's main errs": sfServedMain} {
		_, err := run("scope.other", erring)
		require.Error(t, err, name)
		assert.True(t, errors.Is(err, ErrEvidenceUnavailable), "%s: %v", name, err)
	}
	pass, err := run("", sfStaleMain)
	require.NoError(t, err, "an external that declares no servedMain never asks")
	assert.True(t, pass)
	pass, err = run("scope.main", sfStaleMain)
	require.NoError(t, err, "neither external reads the main the hook cannot answer for")
	assert.True(t, pass)
}

// No served-main hook is not a failed hook. With none, an external that
// declares servedMain is refused before anything is searched, even for a scan
// no build could admit; a hook that errs is asked only about a scan with a
// build left, so the same scan is rejected, not refused
// (SubjectFrom.lean, no_hook_versus_failed_hook).
func TestSubjectFromNoServedHookIsNotAFailedHook(t *testing.T) {
	scanner, builder := newInvFixture(t), newInvFixture(t)
	corpus := []source.CollectionEnvelope{sfScanMain(t, scanner, "scan-1", sfServedMain)}
	_, _, _, err := sfVerify(t, scanner, builder, sfRun{corpus: corpus, edit: sfServedPolicy, noServed: true,
		reachable: map[string]bool{sfMain: true}})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrEvidenceUnavailable), "%v", err)
	pass, _, _, err := sfVerify(t, scanner, builder, sfRun{corpus: corpus, edit: sfServedPolicy,
		servedErr: errors.New("ledger down"), reachable: map[string]bool{sfMain: true}})
	require.NoError(t, err)
	assert.False(t, pass)
	pass, _, _, err = sfVerify(t, scanner, builder, sfRun{corpus: corpus, noServed: true, reachable: map[string]bool{sfMain: true}})
	require.NoError(t, err, "an external with no servedMain needs no hook")
	assert.False(t, pass)
}
