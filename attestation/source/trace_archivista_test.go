// jade:ring local

package source

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/gitoid"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/stretchr/testify/require"
)

// traceHTTPCorpus signs n companion wrappers that all name one digest. Those at
// the positions in decoyAt carry another body, so only the rest match.
func traceHTTPCorpus(t *testing.T, n int, decoyAt map[int]bool) (string, []byte, []string, map[string][]byte) {
	t.Helper()
	body := []byte(`{"_meta":{"version":"v0.2"},"cmd":["make"]}`)
	digest := sha256Hex(body)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer, err := cryptoutil.NewSigner(key, cryptoutil.SignWithHash(crypto.SHA256))
	require.NoError(t, err)
	ids := []string{}
	corpus := map[string][]byte{}
	for i := 0; i < n; i++ {
		predicate := body
		if decoyAt[i] {
			predicate = []byte(`{"_meta":{"version":"v0.2"},"cmd":["evil"],"n":` + strconv.Itoa(i) + `}`)
		}
		payload, err := json.Marshal(intoto.Statement{Type: intoto.StatementType, PredicateType: attestation.TraceCompanionType, Predicate: predicate,
			Subject: []intoto.Subject{{Name: attestation.TraceCompanionSubject, Digest: map[string]string{"sha256": digest}}}})
		require.NoError(t, err)
		env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload), dsse.SignWithSigners(signer))
		require.NoError(t, err)
		raw, err := json.Marshal(env)
		require.NoError(t, err)
		gid, err := gitoid.New(bytes.NewReader(raw), gitoid.WithSha256(), gitoid.WithContentLength(int64(len(raw))))
		require.NoError(t, err)
		ids = append(ids, gid.String())
		corpus[gid.String()] = raw
	}
	return digest, body, ids, corpus
}

func traceLookupOf(src Sourcer) func(string) ([]byte, bool) {
	return TraceLookup(context.Background(), src, attestation.TraceCompanionType, attestation.MaxTraceCompanionBytes)
}

// A companion fetch is content addressed: one bounded download at a time,
// stopping at the first exact match, and never touching the seen-sets the
// policy searches share (#13551).
func TestArchivistaTraceHTTPStopsAtFirstMatchAndLeavesSeenSets(t *testing.T) {
	digest, body, ids, corpus := traceHTTPCorpus(t, 17, nil)
	client, downloads := inventoryHTTPClient(t, ids, corpus, nil)
	src := NewArchivistaSource(client)
	got, ok := traceLookupOf(src)(digest)
	require.True(t, ok)
	require.Equal(t, body, got)
	require.Equal(t, int64(1), downloads.Load(), "the lookup stops at the first exact match")
	require.Empty(t, src.seenPredicateGitoids, "a companion lookup must not consume the shared predicate seen-set")
}

// An earlier search that saw the companion's envelope must not hide it.
func TestArchivistaTraceHTTPIgnoresEarlierSearches(t *testing.T) {
	digest, body, ids, corpus := traceHTTPCorpus(t, 3, nil)
	client, _ := inventoryHTTPClient(t, ids, corpus, nil)
	src := NewArchivistaSource(client)
	src.seenCollectionGitoids = append([]string{}, ids...)
	src.seenPredicateGitoids = append([]string{}, ids...)
	got, ok := traceLookupOf(src)(digest)
	require.True(t, ok, "the companion was hidden by another search's seen-set")
	require.Equal(t, body, got)
	require.Equal(t, ids, src.seenPredicateGitoids)
}

// Every listed envelope may be tried: decoys under the companion's digest ahead
// of the real one cost downloads, never the evidence.
func TestArchivistaTraceHTTPFindsTheCompanionBehindDecoys(t *testing.T) {
	const decoys = 40
	decoyAt := map[int]bool{}
	for i := 0; i < decoys; i++ {
		decoyAt[i] = true
	}
	digest, body, ids, corpus := traceHTTPCorpus(t, decoys+1, decoyAt)
	client, downloads := inventoryHTTPClient(t, ids, corpus, nil)
	got, ok := traceLookupOf(NewArchivistaSource(client))(digest)
	require.True(t, ok, "the companion sat behind %d decoys and was not found", decoys)
	require.Equal(t, body, got)
	require.Equal(t, int64(decoys+1), downloads.Load())
}

// Each download is held to the companion's wire bound, refused before the body
// is read, and a store error is an error, not a verified absence.
func TestArchivistaTraceHTTPBoundsEachDownload(t *testing.T) {
	digest, _, ids, corpus := traceHTTPCorpus(t, 1, nil)
	client, downloads := inventoryHTTPClient(t, ids, corpus, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(attestation.MaxTraceCompanionEnvelopeBytes+1))
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, err := NewArchivistaSource(client).SearchByPredicateType(ctx, []string{attestation.TraceCompanionType}, []string{digest})
	require.ErrorContains(t, err, "byte limit", "the companion fetch must refuse its wire ceiling before waiting for the body")
	require.NoError(t, ctx.Err(), "overflow must not wait for the caller deadline")
	require.Equal(t, int64(1), downloads.Load())
}

// The producer, the decoders and the fetch read one ceiling, and that ceiling
// is one a verifier can actually download: the envelope bound fits the
// Archivista client's cap, and the next MiB up would not.
func TestTraceCompanionCeilingFitsTheDownloadCap(t *testing.T) {
	envelope := func(predicate int) int64 {
		return int64(base64.StdEncoding.EncodedLen(predicate+4096) + (1 << 20))
	}
	require.Equal(t, envelope(attestation.MaxTraceCompanionBytes), attestation.MaxTraceCompanionEnvelopeBytes)
	require.LessOrEqual(t, attestation.MaxTraceCompanionEnvelopeBytes, int64(archivista.MaxDownloadBytes))
	require.Greater(t, envelope(attestation.MaxTraceCompanionBytes+(1<<20)), int64(archivista.MaxDownloadBytes))
}
