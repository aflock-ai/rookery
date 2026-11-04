// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package policyverify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/source"
)

// The trace companion is looked up by the sha256 the signed v0.3 skeleton
// names. Whatever the store returns for that digest is untrusted bytes: the
// lookup hands the engine a body only when it hashes to the digest asked for.

type traceSource struct {
	candidates []source.StatementEnvelope
	asked      [][]string
}

func (s *traceSource) Search(context.Context, string, []string, []string) ([]source.CollectionEnvelope, error) {
	return nil, nil
}

func (s *traceSource) SearchByPredicateType(_ context.Context, types, digests []string) ([]source.StatementEnvelope, error) {
	s.asked = append(s.asked, append(append([]string{}, types...), digests...))
	return s.candidates, nil
}

func traceCandidate(t *testing.T, predicateType string, predicate []byte, subjectName, subjectSHA string) source.StatementEnvelope {
	t.Helper()
	stmt := intoto.Statement{
		Type:          intoto.StatementType,
		PredicateType: predicateType,
		Predicate:     json.RawMessage(predicate),
		Subject:       []intoto.Subject{{Name: subjectName, Digest: map[string]string{"sha256": subjectSHA}}},
	}
	payload, err := json.Marshal(stmt)
	if err != nil {
		t.Fatal(err)
	}
	return source.StatementEnvelope{Envelope: dsse.Envelope{PayloadType: intoto.PayloadType, Payload: payload}}
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestTraceLookupReturnsTheBodyThatHashesToTheDigest(t *testing.T) {
	// The producer hashes json.Marshal(json.RawMessage(body)): compact, with
	// HTML characters escaped. A predicate carrying "<" and "&" is the case a
	// byte-for-byte lookup of the DSSE payload would get wrong.
	body := []byte(`{ "cmd": ["gcc", "-DX=<y&z>"], "exitcode": 0 }`)
	bound, err := json.Marshal(json.RawMessage(body))
	if err != nil {
		t.Fatal(err)
	}
	digest := sum(bound)
	src := &traceSource{candidates: []source.StatementEnvelope{
		traceCandidate(t, traceCompanionType, body, traceSubjectName, digest),
	}}

	got, ok := sourceTraceLookup(context.Background(), src)(digest)
	if !ok {
		t.Fatal("a companion whose predicate hashes to the digest was not found")
	}
	if sum(got) != digest {
		t.Errorf("the returned body hashes to %s, not the digest asked for %s", sum(got), digest)
	}
	want := []string{attestation.TraceCompanionType, attestation.TraceCompanionTypeV02, digest}
	if len(src.asked) != 1 || !slices.Equal(src.asked[0], want) {
		t.Errorf("the source was asked %v, want both companion types and the digest %v", src.asked, want)
	}
}

// A coalesced companion (command-run-trace/v0.2) is found the same way, and
// a statement of any other type carrying the same bytes is not.
func TestTraceLookupFindsTheV02CompanionAndNoOtherType(t *testing.T) {
	body := []byte(`{"_meta":{"version":"trace/v0.2"}}`)
	bound, _ := json.Marshal(json.RawMessage(body))
	digest := sum(bound)
	other := &traceSource{candidates: []source.StatementEnvelope{
		traceCandidate(t, "https://aflock.ai/attestations/command-run-trace/v0.9", body, traceSubjectName, digest),
	}}
	if _, ok := sourceTraceLookup(context.Background(), other)(digest); ok {
		t.Fatal("a statement of an unknown trace version was released")
	}
	src := &traceSource{candidates: []source.StatementEnvelope{
		traceCandidate(t, attestation.TraceCompanionTypeV02, body, traceSubjectName, digest),
	}}
	if got, ok := sourceTraceLookup(context.Background(), src)(digest); !ok || sum(got) != digest {
		t.Fatalf("the v0.2 companion was not found: %v", ok)
	}
}

func TestTraceLookupRefusesWhatDoesNotMatch(t *testing.T) {
	body := []byte(`{"cmd":["make"],"exitcode":0}`)
	bound, _ := json.Marshal(json.RawMessage(body))
	digest := sum(bound)
	other := []byte(`{"cmd":["make"],"exitcode":1}`)
	otherBound, _ := json.Marshal(json.RawMessage(other))

	for name, cand := range map[string]source.StatementEnvelope{
		"predicate hashes to something else":  traceCandidate(t, traceCompanionType, other, traceSubjectName, digest),
		"right bytes, wrong predicate type":   traceCandidate(t, "https://aflock.ai/attestations/command-run/v0.2", body, traceSubjectName, digest),
		"right bytes, subject names no trace": traceCandidate(t, traceCompanionType, body, "something-else", digest),
		"right bytes, subject digest differs": traceCandidate(t, traceCompanionType, body, traceSubjectName, sum(otherBound)),
		"empty payload":                       {Envelope: dsse.Envelope{PayloadType: intoto.PayloadType}},
	} {
		src := &traceSource{candidates: []source.StatementEnvelope{cand}}
		if got, ok := sourceTraceLookup(context.Background(), src)(digest); ok {
			t.Errorf("%s: handed the engine %d bytes it must not trust", name, len(got))
		}
	}
}

func TestTraceLookupSkipsAWrongCandidateAndFindsTheRightOne(t *testing.T) {
	body := []byte(`{"cmd":["make"],"exitcode":0}`)
	bound, _ := json.Marshal(json.RawMessage(body))
	digest := sum(bound)
	src := &traceSource{candidates: []source.StatementEnvelope{
		traceCandidate(t, traceCompanionType, []byte(`{"cmd":["evil"]}`), traceSubjectName, digest),
		traceCandidate(t, traceCompanionType, body, traceSubjectName, digest),
	}}
	if _, ok := sourceTraceLookup(context.Background(), src)(digest); !ok {
		t.Fatal("a forged candidate ahead of the real companion hid it")
	}
}

func TestTraceLookupRejectsMalformedDigestsWithoutAsking(t *testing.T) {
	src := &traceSource{}
	lookup := sourceTraceLookup(context.Background(), src)
	for _, d := range []string{"", "abc", "ZZ" + sum(nil)[2:], sum(nil) + "00"} {
		if _, ok := lookup(d); ok {
			t.Errorf("digest %q resolved", d)
		}
	}
	if len(src.asked) != 0 {
		t.Errorf("the store was queried %d times for malformed digests", len(src.asked))
	}
}

func TestTraceLookupWithNoSourceFindsNothing(t *testing.T) {
	if _, ok := sourceTraceLookup(context.Background(), nil)(sum(nil)); ok {
		t.Fatal("a nil source resolved a digest")
	}
}

// The setter is reached by a duck-typed assertion in the workflow, like
// SetMaterialManifests: pin the exact method set so a rename is a red build.
func TestAttestorSatisfiesTraceLookupSetter(t *testing.T) {
	var att any = New()
	if _, ok := att.(interface {
		SetTraceLookup(func(string) ([]byte, bool))
	}); !ok {
		t.Fatal("*Attestor no longer has SetTraceLookup(func(string) ([]byte, bool))")
	}
}

// The same property at any depth: a cap on inspected candidates is a cap an
// uploader can fill with decoys under the companion's subject digest. The count
// is well above any bound this lookup has ever had.
func TestTraceLookupFindsTheCompanionBehindAnyNumberOfDecoys(t *testing.T) {
	body := []byte(`{"cmd":["make"],"exitcode":0}`)
	bound, _ := json.Marshal(json.RawMessage(body))
	digest := sum(bound)

	const decoys = 257
	candidates := make([]source.StatementEnvelope, 0, decoys+1)
	for i := 0; i < decoys; i++ {
		candidates = append(candidates, traceCandidate(t, traceCompanionType, []byte(`{"cmd":["evil"],"n":`+strconv.Itoa(i)+`}`), traceSubjectName, digest))
	}
	candidates = append(candidates, traceCandidate(t, traceCompanionType, body, traceSubjectName, digest))

	if _, ok := sourceTraceLookup(context.Background(), &traceSource{candidates: candidates})(digest); !ok {
		t.Fatalf("the companion sat behind %d decoys and was not found", decoys)
	}
}

// The lookup's bounds limit what it retains, never what it answers. A verify
// that has already asked for many digests, or already retains its byte budget,
// still finds the next valid companion: otherwise how many skeletons a collection
// names ahead of a real one decides whether real evidence is refused.
func TestTraceLookupBoundsRetentionNotEligibility(t *testing.T) {
	body := []byte(`{"cmd":["make"],"exitcode":0}`)
	bound, _ := json.Marshal(json.RawMessage(body))
	digest := sum(bound)
	src := &traceSource{candidates: []source.StatementEnvelope{traceCandidate(t, traceCompanionType, body, traceSubjectName, digest)}}
	lookup := sourceTraceLookup(context.Background(), src)

	const misses = 257 // above every count bound this lookup has had
	for i := 0; i < misses; i++ {
		if _, ok := lookup(sum([]byte("miss-" + strconv.Itoa(i)))); ok {
			t.Fatalf("miss %d was answered", i)
		}
	}
	if _, ok := lookup(digest); !ok {
		t.Fatalf("the companion was refused after %d other digests were asked for", misses)
	}
	asked := len(src.asked)
	lookup(sum([]byte("miss-0")))
	if len(src.asked) != asked {
		t.Error("a digest the store already answered without a match was asked for again")
	}
}

func TestTraceLookupReturnsACompanionPastTheRetainedByteBudget(t *testing.T) {
	body := []byte(`{"cmd":["make"],"exitcode":0}`)
	bound, _ := json.Marshal(json.RawMessage(body))
	digest := sum(bound)
	src := &traceSource{candidates: []source.StatementEnvelope{traceCandidate(t, traceCompanionType, body, traceSubjectName, digest)}}

	saved := traceRetainedBytes
	traceRetainedBytes = len(bound) - 1
	t.Cleanup(func() { traceRetainedBytes = saved })
	full := sourceTraceLookup(context.Background(), src)
	for i := 0; i < 2; i++ {
		got, ok := full(digest)
		if !ok || sum(got) != digest {
			t.Fatalf("call %d: a companion over the retained-byte budget was refused instead of returned uncached", i)
		}
	}
}
