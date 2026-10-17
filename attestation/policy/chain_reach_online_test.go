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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/gitoid"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Online verify against an Archivista server (#13343): the same digest-only
// chain the offline tests run, but the evidence is served over HTTP and the
// producers are named by the server's producerSubjects query.

// fakeLeaf is the wire shape of a producerSubjects leaf, spelled locally so
// this file also builds against a client without the query (the red run).
type fakeLeaf struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type fakeArchivista struct {
	t      *testing.T
	byID   map[string][]byte // gitoid -> raw envelope JSON
	name   map[string]string // gitoid -> collection name
	digest map[string][]string
	// producers answers producerSubjects; nil answers from the corpus the way
	// the platform's matcher does (a MemorySource over the same envelopes).
	producers func(w http.ResponseWriter, collectionName string, leaves []fakeLeaf)
	mem       *source.MemorySource
}

func newFakeArchivista(t *testing.T, corpus []source.CollectionEnvelope) *fakeArchivista {
	t.Helper()
	fa := &fakeArchivista{t: t, byID: map[string][]byte{}, name: map[string]string{}, digest: map[string][]string{}, mem: source.NewMemorySource()}
	for _, ce := range corpus {
		raw, err := json.Marshal(ce.Envelope)
		require.NoError(t, err)
		gid, err := gitoid.New(bytes.NewReader(raw), gitoid.WithSha256(), gitoid.WithContentLength(int64(len(raw))))
		require.NoError(t, err)
		id := gid.String()
		var stmt intoto.Statement
		require.NoError(t, json.Unmarshal(ce.Envelope.Payload, &stmt))
		var coll struct {
			Name string `json:"name"`
		}
		require.NoError(t, json.Unmarshal(stmt.Predicate, &coll))
		fa.byID[id], fa.name[id] = raw, coll.Name
		for _, s := range stmt.Subject {
			fa.digest[id] = append(fa.digest[id], s.Digest["sha256"])
		}
		require.NoError(t, fa.mem.LoadEnvelope(id, ce.Envelope))
	}
	return fa
}

func (fa *fakeArchivista) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/download/") {
		raw, ok := fa.byID[strings.TrimPrefix(r.URL.Path, "/download/")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(raw)
		return
	}
	var req struct {
		Query     string          `json:"query"`
		Variables json.RawMessage `json:"variables"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if strings.Contains(req.Query, "producerSubjects") {
		var v struct {
			CollectionName string     `json:"collectionName"`
			Leaves         []fakeLeaf `json:"leaves"`
		}
		require.NoError(fa.t, json.Unmarshal(req.Variables, &v))
		if fa.producers != nil {
			fa.producers(w, v.CollectionName, v.Leaves)
			return
		}
		leaves := make([]source.ProducerLeaf, 0, len(v.Leaves))
		for _, l := range v.Leaves {
			leaves = append(leaves, source.ProducerLeaf{Path: l.Path, SHA256: l.SHA256})
		}
		roots, err := fa.mem.ProducerSubjects(r.Context(), v.CollectionName, leaves)
		require.NoError(fa.t, err)
		writeProducerAnswer(w, roots)
		return
	}
	var v archivista.SearchGitoidVariables
	require.NoError(fa.t, json.Unmarshal(req.Variables, &v))
	want := map[string]bool{}
	for _, d := range v.SubjectDigests {
		want[d] = true
	}
	excluded := map[string]bool{}
	for _, id := range v.ExcludeGitoids {
		excluded[id] = true
	}
	edges := []any{}
	for id := range fa.byID {
		if excluded[id] || (v.CollectionName != "" && fa.name[id] != v.CollectionName) {
			continue
		}
		hit := len(want) == 0
		for _, d := range fa.digest[id] {
			hit = hit || want[d]
		}
		if hit {
			edges = append(edges, map[string]any{"node": map[string]string{"gitoidSha256": id}})
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"dsses": map[string]any{"edges": edges}}})
}

func writeProducerAnswer(w http.ResponseWriter, roots []string) {
	if roots == nil {
		roots = []string{}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
		"producerSubjects": map[string]any{"roots": roots, "detachedGitoids": []string{}},
	}})
}

// onlineChainVerify runs the verify the way online cilock does:
// MultiSource(MemorySource, ArchivistaSource) under a VerifiedSource.
func onlineChainVerify(t *testing.T, f *invFixture, pol Policy, fa *fakeArchivista, seeds ...string) (bool, map[string]StepResult, error) {
	t.Helper()
	srv := httptest.NewServer(fa)
	t.Cleanup(srv.Close)
	online := source.NewArchivistaSource(archivista.New(srv.URL))
	multi := source.NewMultiSource(source.NewMemorySource(), online)
	vs := source.NewVerifiedSource(multi, dsse.VerifyWithVerifiers(f.verifier))
	return pol.Verify(context.Background(), WithVerifiedSource(vs), WithSubjectDigests(seeds))
}

func TestChainReachOnline_ImageDigestAloneReachesTheBuild(t *testing.T) {
	f := newInvFixture(t)
	corpus := []source.CollectionEnvelope{
		chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR}),
		chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
	}
	pass, results, err := onlineChainVerify(t, f, chainPolicy(f, false), newFakeArchivista(t, corpus), chImage)
	require.NoError(t, err)
	assert.True(t, pass, "results: %+v", results)
	assert.Len(t, results["build"].Passed, 1)
	assert.Len(t, results["push"].Passed, 1)
}

// The Adobe shape (F34): the push's Rego needs the build record, online.
func TestChainReachOnline_ConsumerWhoseRegoNeedsItsProducer(t *testing.T) {
	f := newInvFixture(t)
	corpus := []source.CollectionEnvelope{
		chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR}),
		chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
	}
	pass, results, err := onlineChainVerify(t, f, f34Policy(f), newFakeArchivista(t, corpus), chImage)
	require.NoError(t, err)
	assert.True(t, pass, "results: %+v", results)
}

// A server without the query (upstream Archivista, an older Judge) leaves the
// verify seed-only: a FAIL that names the step it could not look up, never an
// evidence error.
func TestChainReachOnline_ServerWithoutTheQueryIsSeedOnly(t *testing.T) {
	for name, status := range map[string]int{"422": http.StatusUnprocessableEntity, "200 with errors": http.StatusOK} {
		t.Run(name, func(t *testing.T) {
			f := newInvFixture(t)
			corpus := []source.CollectionEnvelope{
				chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR}),
				chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
			}
			fa := newFakeArchivista(t, corpus)
			fa.producers = func(w http.ResponseWriter, _ string, _ []fakeLeaf) {
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]any{{
					"message": `Cannot query field "producerSubjects" on type "Query".`,
				}}})
			}
			pass, results, err := onlineChainVerify(t, f, chainPolicy(f, false), fa, chImage)
			require.NoError(t, err)
			assert.False(t, pass)
			var np ErrNoPassedCollections
			found := false
			for _, rc := range results["build"].Rejected {
				if errors.As(rc.Reason, &np) && np.ProducerLookupUnavailable {
					found = true
				}
			}
			assert.True(t, found, "build names the lookup it could not make: %+v", results["build"].Rejected)
		})
	}
}

// An old server next to evidence that CAN name producers must not cost that
// evidence its producers, however the sources are nested.
func TestChainReachOnline_OldServerBesideLocalEvidenceStillReaches(t *testing.T) {
	f := newInvFixture(t)
	corpus := []source.CollectionEnvelope{
		chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR}),
		chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
	}
	fa := newFakeArchivista(t, nil)
	fa.producers = func(w http.ResponseWriter, _ string, _ []fakeLeaf) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]any{{
			"message": `Cannot query field "producerSubjects" on type "Query".`,
		}}})
	}
	srv := httptest.NewServer(fa)
	t.Cleanup(srv.Close)
	mem := source.NewMemorySource()
	for _, e := range corpus {
		require.NoError(t, mem.LoadEnvelope(e.Reference, e.Envelope))
	}
	online := source.NewArchivistaSource(archivista.New(srv.URL))
	nested := source.NewMultiSource(source.NewMultiSource(mem, online))
	vs := source.NewVerifiedSource(nested, dsse.VerifyWithVerifiers(f.verifier))
	pass, results, err := chainPolicy(f, false).Verify(context.Background(), WithVerifiedSource(vs), WithSubjectDigests([]string{chImage}))
	require.NoError(t, err)
	assert.True(t, pass, "the local build is still reached: %+v", results)
}

// Any other server failure is an evidence error, never "no producer".
func TestChainReachOnline_ServerErrorIsEvidenceUnavailable(t *testing.T) {
	f := newInvFixture(t)
	corpus := []source.CollectionEnvelope{
		chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR}),
		chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
	}
	fa := newFakeArchivista(t, corpus)
	fa.producers = func(w http.ResponseWriter, _ string, _ []fakeLeaf) {
		w.WriteHeader(http.StatusInternalServerError)
	}
	_, _, err := onlineChainVerify(t, f, chainPolicy(f, false), fa, chImage)
	require.ErrorIs(t, err, ErrEvidenceUnavailable)
}

// The server's answer is a hint. A root it names is searched and verified like
// any seed, so a lying server cannot make an untrusted or unrelated collection
// count as the producer.
func TestChainReachOnline_ServerHintIsVerifiedLikeAnySeed(t *testing.T) {
	other := newInvFixture(t)
	for name, corpus := range map[string]func(f *invFixture) []source.CollectionEnvelope{
		"root signed by an untrusted key": func(f *invFixture) []source.CollectionEnvelope {
			return []source.CollectionEnvelope{
				chainColl(t, other, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR}),
				chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
			}
		},
		"root whose collection only consumed the file": func(f *invFixture) []source.CollectionEnvelope {
			return []source.CollectionEnvelope{
				chainColl(t, f, "build-1", "build", chRootB1, map[string]string{"app.war": chWAR}, map[string]string{"other.bin": chJar}),
				chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInvFixture(t)
			fa := newFakeArchivista(t, corpus(f))
			fa.producers = func(w http.ResponseWriter, _ string, _ []fakeLeaf) {
				writeProducerAnswer(w, []string{cryptoutil.SubjectDigestKey("sha256", chRootB1)})
			}
			pass, results, err := onlineChainVerify(t, f, chainPolicy(f, false), fa, chImage)
			require.NoError(t, err)
			assert.False(t, pass, "results: %+v", results)
			assert.Empty(t, results["build"].Passed)
		})
	}
}
