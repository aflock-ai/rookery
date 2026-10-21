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
	"crypto"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests pin docs/design/verify-by-artifact-chain.md: a verify seeded with
// only the image digest reaches the build that produced what the push consumed,
// and only through verified, signed material, never through a caller seed or an
// unverified collection.

const chainType = "https://test.chain/matprod/v0.1"

const (
	chImage   = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	chDeploy  = "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1"
	chRootB1  = "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"
	chRootB2  = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
	chRootP1  = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
	chWAR     = "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1"
	chWAR2    = "e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2"
	chJar     = "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1"
	chJarBad  = "f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2"
	chImgFile = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2"
)

type chainAttestor struct {
	Mats  map[string]cryptoutil.DigestSet `json:"materials"`
	Prods map[string]attestation.Product  `json:"products"`
	Root  string                          `json:"root,omitempty"`
}

func (a *chainAttestor) Name() string                                 { return chainType }
func (a *chainAttestor) Type() string                                 { return chainType }
func (a *chainAttestor) RunType() attestation.RunType                 { return attestation.PostProductRunType }
func (a *chainAttestor) Schema() *jsonschema.Schema                   { return nil }
func (a *chainAttestor) Attest(*attestation.AttestationContext) error { return nil }
func (a *chainAttestor) Materials() map[string]cryptoutil.DigestSet   { return a.Mats }
func (a *chainAttestor) Products() map[string]attestation.Product     { return a.Prods }
func (a *chainAttestor) VerifyInlineLeaves() error                    { return nil }
func (a *chainAttestor) HasInlineLeaves() bool                        { return true }
func (a *chainAttestor) Subjects() map[string]cryptoutil.DigestSet {
	if a.Root == "" {
		return nil
	}
	return map[string]cryptoutil.DigestSet{"tree:products": {cryptoutil.DigestValue{Hash: crypto.SHA256}: a.Root}}
}

var chainRegisterOnce sync.Once

func sha(d string) cryptoutil.DigestSet {
	return cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: d}
}

// chainColl signs a collection for step whose statement subject is subject and
// whose one attestor records mats and prods (path -> sha256).
func chainColl(t *testing.T, f *invFixture, ref, step, subject string, mats, prods map[string]string) source.CollectionEnvelope {
	t.Helper()
	chainRegisterOnce.Do(func() {
		attestation.RegisterAttestation(chainType, chainType, attestation.PostProductRunType,
			func() attestation.Attestor { return &chainAttestor{} })
	})
	a := chainAttestor{Mats: map[string]cryptoutil.DigestSet{}, Prods: map[string]attestation.Product{}}
	for p, d := range mats {
		a.Mats[p] = sha(d)
	}
	for p, d := range prods {
		a.Prods[p] = attestation.Product{Digest: sha(d)}
	}
	if len(prods) > 0 {
		a.Root = subject
	}
	body, err := json.Marshal(a)
	require.NoError(t, err)
	return invCollection(t, f, ref, step, []string{subject}, map[string]string{chainType: string(body)}, nil)
}

func chainPolicy(f *invFixture, deploy bool) Policy {
	steps := map[string]Step{
		"build": {Name: "build", Attestations: []Attestation{{Type: chainType}}, Functionaries: []Functionary{f.functionary()}},
		"push":  {Name: "push", Attestations: []Attestation{{Type: chainType}}, Functionaries: []Functionary{f.functionary()}, ArtifactsFrom: []string{"build"}},
	}
	if deploy {
		steps["deploy"] = Step{Name: "deploy", Attestations: []Attestation{{Type: chainType}}, Functionaries: []Functionary{f.functionary()}, ArtifactsFrom: []string{"push"}}
	}
	return Policy{Expires: metav1.Time{Time: time.Now().Add(time.Hour)}, PublicKeys: f.publicKeys(), Steps: steps}
}

func chainVerify(t *testing.T, f *invFixture, pol Policy, wrap func(*source.MemorySource) source.Sourcer, corpus []source.CollectionEnvelope, seeds ...string) (bool, map[string]StepResult, error) {
	t.Helper()
	mem := source.NewMemorySource()
	for _, e := range corpus {
		require.NoError(t, mem.LoadEnvelope(e.Reference, e.Envelope))
	}
	var src source.Sourcer = mem
	if wrap != nil {
		src = wrap(mem)
	}
	vs := source.NewVerifiedSource(src, dsse.VerifyWithVerifiers(f.verifier))
	return pol.Verify(context.Background(), WithVerifiedSource(vs), WithSubjectDigests(seeds))
}

func chainPassedRefs(r StepResult) []string {
	out := make([]string, 0, len(r.Passed))
	for _, pc := range r.Passed {
		out = append(out, pc.Collection.Reference)
	}
	return out
}

func TestChainReach_ImageDigestAloneReachesTheBuild(t *testing.T) {
	f := newInvFixture(t)
	corpus := []source.CollectionEnvelope{
		chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"target/app.war": chWAR}),
		chainColl(t, f, "push-1", "push", chImage, map[string]string{"target/app.war": chWAR}, nil),
	}

	pass, results, err := chainVerify(t, f, chainPolicy(f, false), nil, corpus, chImage)
	require.NoError(t, err)
	assert.True(t, pass)
	assert.Equal(t, []string{"build-1"}, chainPassedRefs(results["build"]))
	assert.Equal(t, []string{"push-1"}, chainPassedRefs(results["push"]))

	// The same corpus through a source that cannot name producers is the
	// seed-only verdict: the build is never reached.
	pass, results, err = chainVerify(t, f, chainPolicy(f, false), func(m *source.MemorySource) source.Sourcer { return searchOnly{m} }, corpus, chImage)
	require.NoError(t, err)
	assert.False(t, pass)
	assert.Empty(t, results["build"].Passed)
}

func TestChainReach_RefusesWhatVerifiedEvidenceDoesNotLink(t *testing.T) {
	other := newInvFixture(t)
	cases := map[string]func(f *invFixture) []source.CollectionEnvelope{
		"push signed by a key the policy does not trust": func(f *invFixture) []source.CollectionEnvelope {
			return []source.CollectionEnvelope{
				chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR}),
				chainColl(t, other, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
			}
		},
		"build signed by a key the policy does not trust": func(f *invFixture) []source.CollectionEnvelope {
			return []source.CollectionEnvelope{
				chainColl(t, other, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR}),
				chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
			}
		},
		"no build produced the WAR the push consumed": func(f *invFixture) []source.CollectionEnvelope {
			return []source.CollectionEnvelope{
				chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR2}),
				chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
			}
		},
		"the build produced the WAR bytes at another path": func(f *invFixture) []source.CollectionEnvelope {
			return []source.CollectionEnvelope{
				chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"other/app.war": chWAR}),
				chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
			}
		},
		"an empty file names no producer": func(f *invFixture) []source.CollectionEnvelope {
			return []source.CollectionEnvelope{
				chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": emptyFileSHA256}),
				chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": emptyFileSHA256}, nil),
			}
		},
	}
	for name, corpus := range cases {
		t.Run(name, func(t *testing.T) {
			f := newInvFixture(t)
			pass, results, err := chainVerify(t, f, chainPolicy(f, false), nil, corpus(f), chImage)
			require.NoError(t, err)
			assert.False(t, pass)
			assert.Empty(t, results["build"].Passed)
		})
	}
}

func TestChainReach_ProducerOfAPrunedConsumerIsAnOrphan(t *testing.T) {
	f := newInvFixture(t)
	corpus := []source.CollectionEnvelope{
		chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR}),
		chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
		// push-2 also names the image. It consumed app.war from build-2, but
		// also a lib.jar build-2 produced with other bytes, so push-2 fails
		// the artifact compare. build-2 was reached only through push-2.
		chainColl(t, f, "build-2", "build", chRootB2, nil, map[string]string{"app.war": chWAR2, "lib.jar": chJar}),
		chainColl(t, f, "push-2", "push", chImage, map[string]string{"app.war": chWAR2, "lib.jar": chJarBad}, nil),
	}

	pass, results, err := chainVerify(t, f, chainPolicy(f, false), nil, corpus, chImage)
	require.NoError(t, err)
	assert.True(t, pass)
	assert.Equal(t, []string{"push-1"}, chainPassedRefs(results["push"]))
	assert.Equal(t, []string{"build-1"}, chainPassedRefs(results["build"]), "build-2 must not witness: only a pruned consumer pointed at it")
	var orphan ErrChainOrphan
	found := false
	for _, rc := range results["build"].Rejected {
		if errors.As(rc.Reason, &orphan) && rc.Collection.Reference == "build-2" {
			found = true
		}
	}
	assert.True(t, found, "build-2 is rejected as an orphan")
}

func TestChainReach_FollowsMoreThanOneHop(t *testing.T) {
	f := newInvFixture(t)
	deploy := chainColl(t, f, "deploy-1", "deploy", chDeploy, map[string]string{"image.ref": chImgFile}, nil)
	push := chainColl(t, f, "push-1", "push", chRootP1, map[string]string{"app.war": chWAR}, map[string]string{"image.ref": chImgFile})

	pass, results, err := chainVerify(t, f, chainPolicy(f, true), nil, []source.CollectionEnvelope{
		deploy, push, chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR}),
	}, chDeploy)
	require.NoError(t, err)
	assert.True(t, pass)
	assert.Equal(t, []string{"build-1"}, chainPassedRefs(results["build"]))

	pass, results, err = chainVerify(t, f, chainPolicy(f, true), nil, []source.CollectionEnvelope{
		deploy, push, chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR2}),
	}, chDeploy)
	require.NoError(t, err)
	assert.False(t, pass, "a broken second hop fails the verify")
	assert.Empty(t, results["build"].Passed)
}

func TestChainReach_LookupErrorIsNotNoProducer(t *testing.T) {
	f := newInvFixture(t)
	corpus := []source.CollectionEnvelope{
		chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR}),
		chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
	}
	_, _, err := chainVerify(t, f, chainPolicy(f, false), func(m *source.MemorySource) source.Sourcer { return failingFinder{m} }, corpus, chImage)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrEvidenceUnavailable)
	assert.True(t, strings.Contains(err.Error(), "finding producers"))
}

// Discovery can take more hops than there are steps: a consumer reached in one
// hop may, through its attestationsFrom context, need a producer only the next
// hop reaches. The loop must run until nothing new is derived, and a limit hit
// while still discovering is an error, never a verdict.
func TestChainReach_HopsRunUntilNothingNewNotToTheStepCount(t *testing.T) {
	const discoveries = 7 // more hops than any policy here has steps
	hops := 0
	hop := func(chained map[string][]string) (map[string]StepResult, map[string][]string, error) {
		hops++
		require.Len(t, chained["build"], hops-1, "every hop sees every seed derived before it")
		if hops > discoveries {
			return map[string]StepResult{"build": {Step: "build"}}, map[string][]string{"build": chained["build"]}, nil
		}
		seed := "sha256:" + strings.Repeat(string(rune('a'+hops)), 64)
		return nil, map[string][]string{"build": {seed}}, nil
	}

	results, err := runChainHops(maxChainHops, hop)
	require.NoError(t, err)
	assert.Equal(t, discoveries+1, hops, "the hop after the last discovery is the one whose results are returned")
	assert.Contains(t, results, "build")

	hops = 0
	_, err = runChainHops(3, hop)
	var notConverged ErrChainReachNotConverged
	require.ErrorAs(t, err, &notConverged, "a limit hit while still discovering must not return a verdict")
	assert.Equal(t, 3, notConverged.Hops)
}

// The source's producer hint is unsigned. A hint naming a build that merely
// CONSUMED the WAR (a material, not a product) passes the artifact compare,
// which reads materials and products together; the chain still refuses it.
func TestChainReach_HintToACollectionThatOnlyConsumedTheFileIsRefused(t *testing.T) {
	f := newInvFixture(t)
	corpus := []source.CollectionEnvelope{
		chainColl(t, f, "build-x", "build", chRootB2, map[string]string{"app.war": chWAR}, map[string]string{"other.bin": chJar}),
		chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
	}
	hint := func(m *source.MemorySource) source.Sourcer { return fixedHint{m, "sha256:" + chRootB2} }

	pass, results, err := chainVerify(t, f, chainPolicy(f, false), hint, corpus, chImage)
	require.NoError(t, err)
	assert.False(t, pass)
	assert.Empty(t, results["build"].Passed)
}

type fixedHint struct {
	*source.MemorySource
	seed string
}

func (h fixedHint) ProducerSubjects(context.Context, string, []source.ProducerLeaf) ([]string, error) {
	return []string{h.seed}, nil
}

type searchOnly struct{ m *source.MemorySource }

func (s searchOnly) Search(ctx context.Context, name string, subjects, atts []string) ([]source.CollectionEnvelope, error) {
	return s.m.Search(ctx, name, subjects, atts)
}

func (s searchOnly) SearchByPredicateType(ctx context.Context, types, subjects []string) ([]source.StatementEnvelope, error) {
	return s.m.SearchByPredicateType(ctx, types, subjects)
}

type failingFinder struct{ *source.MemorySource }

func (failingFinder) ProducerSubjects(context.Context, string, []source.ProducerLeaf) ([]string, error) {
	return nil, errors.New("index unavailable")
}
