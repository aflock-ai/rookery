// jade:ring local

package source

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"testing"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/stretchr/testify/require"
)

const testTraceType = "https://aflock.ai/attestations/command-run-trace/v0.1"

type traceStore struct {
	candidates []StatementEnvelope
	asked      int
}

func (s *traceStore) Search(context.Context, string, []string, []string) ([]CollectionEnvelope, error) {
	return nil, nil
}

func (s *traceStore) SearchByPredicateType(_ context.Context, types []string, _ []string) ([]StatementEnvelope, error) {
	s.asked++
	if len(types) != 1 || types[0] != testTraceType {
		panic("trace lookup asked for the wrong predicate type")
	}
	return s.candidates, nil
}

func traceCandidate(t *testing.T, predicateType string, predicate []byte) StatementEnvelope {
	t.Helper()
	payload, err := json.Marshal(intoto.Statement{Type: intoto.StatementType, PredicateType: predicateType, Predicate: predicate})
	require.NoError(t, err)
	return StatementEnvelope{Envelope: dsse.Envelope{PayloadType: intoto.PayloadType, Payload: payload}}
}

func TestTraceLookupReturnsOnlyTheBodyThatHashesToTheDigest(t *testing.T) {
	body := []byte(`{"_meta":{"version":"v0.2"}}`)
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])

	store := &traceStore{candidates: []StatementEnvelope{
		traceCandidate(t, testTraceType, []byte(`{"_meta":{"version":"v0.2"},"x":1}`)), // another body
		traceCandidate(t, "https://aflock.ai/attestations/command-run/v0.2", body),     // right bytes, wrong type
		traceCandidate(t, testTraceType, body),
	}}
	lookup := TraceLookup(context.Background(), store, testTraceType, 1<<20)

	got, ok := lookup(digest)
	require.True(t, ok)
	require.Equal(t, body, got)

	_, _ = lookup(digest)
	require.Equal(t, 1, store.asked, "a digest is asked of the store once")
}

func TestTraceLookupRefusesWhatItCannotVouchFor(t *testing.T) {
	body := []byte(`{"_meta":{"version":"v0.2"}}`)
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])

	for name, c := range map[string]struct {
		store    *traceStore
		digest   string
		maxBytes int
	}{
		"no candidates":      {&traceStore{}, digest, 1 << 20},
		"over the byte cap":  {&traceStore{candidates: []StatementEnvelope{traceCandidate(t, testTraceType, body)}}, digest, 4},
		"not a hex digest":   {&traceStore{candidates: []StatementEnvelope{traceCandidate(t, testTraceType, body)}}, "../etc", 1 << 20},
		"upper-case digest":  {&traceStore{candidates: []StatementEnvelope{traceCandidate(t, testTraceType, body)}}, "ABCDEF" + digest[6:], 1 << 20},
		"only a wrong body":  {&traceStore{candidates: []StatementEnvelope{traceCandidate(t, testTraceType, []byte(`{}`))}}, digest, 1 << 20},
		"an undecodable one": {&traceStore{candidates: []StatementEnvelope{{Envelope: dsse.Envelope{Payload: []byte("nope")}}}}, digest, 1 << 20},
	} {
		t.Run(name, func(t *testing.T) {
			_, ok := TraceLookup(context.Background(), c.store, testTraceType, c.maxBytes)(c.digest)
			require.False(t, ok)
		})
	}
	_, ok := TraceLookup(context.Background(), nil, testTraceType, 1<<20)(digest)
	require.False(t, ok, "no source, no companion")
}

// A cap on how many candidates are inspected is a cap an uploader can fill:
// enough decoys under the companion's subject digest ahead of the real one and
// valid evidence is refused. The candidates are already in memory, so every one
// is inspected. The count is well above any bound the lookup has ever had.
func TestTraceLookupFindsTheCompanionBehindAnyNumberOfDecoys(t *testing.T) {
	body := []byte(`{"_meta":{"version":"v0.2"}}`)
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])

	const decoys = 257
	candidates := make([]StatementEnvelope, 0, decoys+1)
	for i := 0; i < decoys; i++ {
		candidates = append(candidates, traceCandidate(t, testTraceType, []byte(`{"_meta":{"version":"v0.2"},"decoy":`+strconv.Itoa(i)+`}`)))
	}
	candidates = append(candidates, traceCandidate(t, testTraceType, body))

	got, ok := TraceLookup(context.Background(), &traceStore{candidates: candidates}, testTraceType, 1<<20)(digest)
	require.True(t, ok, "the companion sat behind %d decoys and was not found", decoys)
	require.Equal(t, body, got)
}

// The cache bound limits what the lookup retains, never what it answers: after
// more distinct digests than the bound, a valid companion is still found, and
// past the retained count it is returned uncached. A miss is asked for once.
func TestTraceLookupBoundsRetentionNotEligibility(t *testing.T) {
	store := &traceStore{}
	bodies := make([][]byte, 130) // past the retained count of 128
	for i := range bodies {
		bodies[i] = []byte(`{"_meta":{"version":"v0.2"},"n":` + strconv.Itoa(i) + `}`)
		store.candidates = append(store.candidates, traceCandidate(t, testTraceType, bodies[i]))
	}
	digestOf := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	lookup := TraceLookup(context.Background(), store, testTraceType, 1<<20)

	const misses = 257 // above every count bound this lookup has had
	for i := 0; i < misses; i++ {
		_, ok := lookup(digestOf([]byte("miss-" + strconv.Itoa(i))))
		require.False(t, ok)
	}
	for i, b := range bodies {
		got, ok := lookup(digestOf(b))
		require.True(t, ok, "companion %d was refused after %d other digests", i, misses+i)
		require.Equal(t, b, got)
	}
	last := digestOf(bodies[len(bodies)-1])
	got, ok := lookup(last)
	require.True(t, ok, "a companion past the retained count is returned again, uncached")
	require.Equal(t, bodies[len(bodies)-1], got)

	asked := store.asked
	_, ok = lookup(digestOf([]byte("miss-0")))
	require.False(t, ok)
	require.Equal(t, asked, store.asked, "a digest the store answered without a match is asked for once")
}

// The retained bytes are bounded too, not only the count: a companion that
// would take the cache past the byte budget is returned uncached, and the
// store is asked again the next time.
func TestTraceLookupBoundsRetainedBytes(t *testing.T) {
	prev := maxRetainedTraceBytes
	t.Cleanup(func() { maxRetainedTraceBytes = prev })
	small := []byte(`{"_meta":{"version":"v0.2"},"n":1}`)
	big := []byte(`{"_meta":{"version":"v0.2"},"n":2,"pad":"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}`)
	maxRetainedTraceBytes = len(small) + len(big) - 1
	store := &traceStore{candidates: []StatementEnvelope{traceCandidate(t, testTraceType, small), traceCandidate(t, testTraceType, big)}}
	digestOf := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	lookup := TraceLookup(context.Background(), store, testTraceType, 1<<20)

	for _, b := range [][]byte{small, big} {
		got, ok := lookup(digestOf(b))
		require.True(t, ok)
		require.Equal(t, b, got)
	}
	asked := store.asked
	got, ok := lookup(digestOf(small))
	require.True(t, ok)
	require.Equal(t, small, got)
	require.Equal(t, asked, store.asked, "the companion inside the budget is served from the cache")
	got, ok = lookup(digestOf(big))
	require.True(t, ok, "a companion past the byte budget is still returned")
	require.Equal(t, big, got)
	require.Equal(t, asked+1, store.asked, "a companion past the byte budget was not retained")
}

// multiTypeStore answers a search for exactly the companion types.
type multiTypeStore struct {
	traceStore
	want []string
}

func (s *multiTypeStore) SearchByPredicateType(_ context.Context, types []string, _ []string) ([]StatementEnvelope, error) {
	if !slices.Equal(types, s.want) {
		panic("trace lookup asked for the wrong predicate types")
	}
	return s.candidates, nil
}

// TraceLookupTypes releases a body of any type it asked for, and only those.
func TestTraceLookupTypesReadsEveryCompanionVersionAndNothingElse(t *testing.T) {
	body := []byte(`{"_meta":{"version":"trace/v0.2"}}`)
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	types := []string{testTraceType, "https://aflock.ai/attestations/command-run-trace/v0.2"}

	store := &multiTypeStore{want: types, traceStore: traceStore{candidates: []StatementEnvelope{
		traceCandidate(t, "https://aflock.ai/attestations/command-run-trace/v0.9", body),
	}}}
	_, ok := TraceLookupTypes(context.Background(), store, types, 1<<20)(digest)
	require.False(t, ok, "a type that was not asked for is not released")

	store.candidates = append(store.candidates, traceCandidate(t, types[1], body))
	got, ok := TraceLookupTypes(context.Background(), store, types, 1<<20)(digest)
	require.True(t, ok)
	require.Equal(t, body, got)
}
