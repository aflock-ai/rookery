// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// blobStore is a trace store that also serves raw sidecar blobs
// (docs/design/planned/cilock-attestation-sidecar.md, 5.3).
type blobStore struct {
	traceStore
	blobs   map[string][]byte
	err     error // returned by FetchBlob instead of a blob, when set
	fetched int
}

func (s *blobStore) FetchBlob(_ context.Context, digest string) (io.ReadCloser, error) {
	s.fetched++
	if s.err != nil {
		return nil, s.err
	}
	b, ok := s.blobs[digest]
	if !ok {
		return nil, ErrBlobNotFound
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func sha(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// coldCacheBody is a v0.2-shaped body the size of the measured cold-cache
// traced release build's companion predicate (43,101,836 bytes, design doc
// section 2): one record per write(2), the dominant term there.
func coldCacheBody(t *testing.T) []byte {
	t.Helper()
	const want = 43_101_836
	var b strings.Builder
	b.Grow(want + 256)
	b.WriteString(`{"_meta":{"version":"v0.2"},"processes":[{"fileOps":{"writes":[`)
	for i := 0; b.Len() < want-64; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"path":"/tmp/go-build/b%04d/_pkg_.a","bytes":4096,"timestamp":"2026-10-22T21:13:08.%09dZ"}`, i%1000, i)
	}
	b.WriteString(`]}}]}`)
	require.Greater(t, b.Len(), 40<<20)
	return []byte(b.String())
}

// The cold-cache-sized trace resolves from its blob alone: no companion
// envelope exists anywhere. Before blob support this lookup found nothing,
// because the only path to a trace was a DSSE companion envelope.
func TestTraceLookupResolvesAColdCacheSizedTraceFromItsBlobAlone(t *testing.T) {
	body := coldCacheBody(t)
	digest := sha(body)
	store := &blobStore{blobs: map[string][]byte{digest: body}}

	got, ok := TraceLookup(context.Background(), store, testTraceType, 64<<20)(digest)
	require.True(t, ok, "a verified blob is the trace")
	require.Equal(t, digest, sha(got))
	require.Zero(t, store.asked, "a verified blob needs no envelope search")
}

// Every way a served blob can differ from the signed digest is refused, and
// none of them stops the companion envelope from still being found.
func TestTraceLookupRefusesEveryBlobItCannotVouchFor(t *testing.T) {
	body := []byte(`{"_meta":{"version":"v0.2"},"processes":[]}`)
	digest := sha(body)
	cases := map[string][]byte{
		"other bytes":  []byte(`{"_meta":{"version":"v0.2"},"processes":[1]}`),
		"truncated":    body[:len(body)-1],
		"extended":     append(append([]byte{}, body...), ' '),
		"over budget":  bytes.Repeat([]byte("x"), 2048),
		"empty":        {},
		"prefix match": body[:10],
	}
	for name, served := range cases {
		t.Run(name, func(t *testing.T) {
			store := &blobStore{blobs: map[string][]byte{digest: served}}
			_, ok := TraceLookup(context.Background(), store, testTraceType, 1024)(digest)
			require.False(t, ok, "bytes that are not the digest are never the trace")

			store = &blobStore{blobs: map[string][]byte{digest: served}}
			store.candidates = []StatementEnvelope{traceCandidate(t, testTraceType, body)}
			got, ok := TraceLookup(context.Background(), store, testTraceType, 1024)(digest)
			require.True(t, ok, "a bad blob does not hide the companion envelope")
			require.Equal(t, body, got)
		})
	}
}

// Absent and unreadable are different answers, and neither is a trace.
func TestTraceLookupTreatsAMissingOrUnreadableBlobAsNoAnswer(t *testing.T) {
	body := []byte(`{"_meta":{"version":"v0.2"}}`)
	digest := sha(body)
	for name, err := range map[string]error{"absent": nil, "store down": errors.New("connection reset")} {
		t.Run(name, func(t *testing.T) {
			store := &blobStore{blobs: map[string][]byte{}, err: err}
			_, ok := TraceLookup(context.Background(), store, testTraceType, 1<<20)(digest)
			require.False(t, ok)
			require.Equal(t, 1, store.asked, "the companion envelope is still searched")

			store = &blobStore{blobs: map[string][]byte{}, err: err}
			store.candidates = []StatementEnvelope{traceCandidate(t, testTraceType, body)}
			got, ok := TraceLookup(context.Background(), store, testTraceType, 1<<20)(digest)
			require.True(t, ok)
			require.Equal(t, body, got)
		})
	}
}

// ReadBlob never reads past maxBytes+1, whatever the stream would produce.
func TestReadBlobStopsOneBytePastTheBudget(t *testing.T) {
	r := &countingReader{r: io.MultiReader(bytes.NewReader(bytes.Repeat([]byte("a"), 1<<20)))}
	_, err := ReadBlob(r, strings.Repeat("0", 64), 1000)
	require.ErrorIs(t, err, ErrBlobTooLarge)
	require.LessOrEqual(t, r.n, 1001, "never past the budget plus one byte")
	_, err = ReadBlob(bytes.NewReader(nil), strings.Repeat("0", 64), 0)
	require.ErrorIs(t, err, ErrBlobTooLarge)
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// MultiSource says "absent" only when every blob source said so.
func TestMultiSourceBlobNeverTurnsAReadErrorIntoAbsent(t *testing.T) {
	body := []byte("x")
	digest := sha(body)
	down := &blobStore{err: errors.New("timeout")}
	empty := &blobStore{blobs: map[string][]byte{}}
	_, err := fetchBlob(context.Background(), NewMultiSource(empty, down), digest, 1024)
	require.Error(t, err)
	require.False(t, blobAnswered(err), "a source that could not be read is not an answer")

	_, err = fetchBlob(context.Background(), NewMultiSource(empty, NewMemorySource()), digest, 1024)
	require.ErrorIs(t, err, ErrBlobNotFound)

	_, err = fetchBlob(context.Background(), NewMultiSource(NewMemorySource()), digest, 1024)
	require.ErrorIs(t, err, errNoBlobSource)

	full := &blobStore{blobs: map[string][]byte{digest: body}}
	got, err := fetchBlob(context.Background(), NewMultiSource(down, full), digest, 1024)
	require.NoError(t, err)
	require.Equal(t, body, got)
}

// failingReader yields some bytes and then a read error.
type failingReader struct{ sent bool }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.sent {
		return 0, errors.New("connection reset mid-stream")
	}
	f.sent = true
	return copy(p, "{"), nil
}

type midStreamFailure struct{ blobStore }

func (m *midStreamFailure) FetchBlob(context.Context, string) (io.ReadCloser, error) {
	return io.NopCloser(&failingReader{}), nil
}

// The first blob source opens a stream that is wrong (other bytes, too many
// bytes, or a read that fails part-way) and the second holds the real blob.
// The lookup must reach the second: no companion envelope exists to fall back
// to. Wrapped in RecordingSource too, as cilock verify --output-bundle does.
func TestAnInvalidFirstBlobSourceNeverHidesAValidSecond(t *testing.T) {
	body := []byte(`{"_meta":{"version":"v0.2"},"processes":[]}`)
	digest := sha(body)
	good := &blobStore{blobs: map[string][]byte{digest: body}}
	firsts := map[string]Sourcer{
		"other bytes":       &blobStore{blobs: map[string][]byte{digest: []byte(`{"_meta":{}}`)}},
		"over budget":       &blobStore{blobs: map[string][]byte{digest: bytes.Repeat([]byte("x"), 4096)}},
		"fails mid-stream":  &midStreamFailure{},
		"store unreachable": &blobStore{err: errors.New("dial tcp: i/o timeout")},
	}
	for name, first := range firsts {
		t.Run(name, func(t *testing.T) {
			for _, src := range []Sourcer{NewMultiSource(first, good), NewRecordingSource(NewMultiSource(NewMemorySource(), first, good))} {
				got, ok := TraceLookup(context.Background(), src, testTraceType, 1024)(digest)
				require.True(t, ok)
				require.Equal(t, body, got)
			}
		})
	}
}

// A miss is remembered only when both stores answered. A blob store that could
// not be read is asked again next time; one that said "absent" is not.
func TestTraceLookupRemembersAMissOnlyWhenEveryStoreAnswered(t *testing.T) {
	digest := sha([]byte(`{"_meta":{"version":"v0.2"}}`))

	down := &blobStore{blobs: map[string][]byte{}, err: errors.New("connection reset")}
	lookup := TraceLookup(context.Background(), down, testTraceType, 1<<20)
	_, _ = lookup(digest)
	_, _ = lookup(digest)
	require.Equal(t, 2, down.fetched, "a store error is retried")

	absent := &blobStore{blobs: map[string][]byte{}}
	lookup = TraceLookup(context.Background(), absent, testTraceType, 1<<20)
	_, _ = lookup(digest)
	_, _ = lookup(digest)
	require.Equal(t, 1, absent.fetched, "a verified miss is remembered")
}
