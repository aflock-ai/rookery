// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package archivista

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func blobServer(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return New(srv.URL)
}

func TestDownloadBlobStreamsTheStoredBytes(t *testing.T) {
	body := []byte(`{"_meta":{"version":"v0.2"}}`)
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	c := blobServer(t, func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/v1/blobs/sha256/"+digest, r.URL.Path)
		_, _ = w.Write(body)
	})
	rc, err := c.DownloadBlob(context.Background(), digest)
	require.NoError(t, err)
	got, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	require.Equal(t, body, got)
}

// 404 is the only verified-absent answer; every other failure is an error that
// is not ErrBlobNotFound.
func TestDownloadBlobSeparatesAbsentFromUnreadable(t *testing.T) {
	digest := strings.Repeat("a", 64)
	c := blobServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	_, err := c.DownloadBlob(context.Background(), digest)
	require.ErrorIs(t, err, ErrBlobNotFound)

	for _, code := range []int{http.StatusInternalServerError, http.StatusForbidden, http.StatusUnauthorized, http.StatusTooManyRequests} {
		c := blobServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
		_, err := c.DownloadBlob(context.Background(), digest)
		require.Error(t, err)
		require.False(t, errors.Is(err, ErrBlobNotFound), "HTTP %d is not absence", code)
	}

	// An encoding this client did not negotiate is never hashed as the blob.
	c = blobServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "zstd")
		_, _ = w.Write([]byte("x"))
	})
	_, err = c.DownloadBlob(context.Background(), digest)
	require.Error(t, err)
	require.False(t, errors.Is(err, ErrBlobNotFound))
}

// The digest becomes a URL path segment, so anything but 64 lowercase hex
// characters is refused before a request is made.
func TestDownloadBlobRefusesADigestThatIsNotHex(t *testing.T) {
	called := false
	c := blobServer(t, func(http.ResponseWriter, *http.Request) { called = true })
	for _, d := range []string{"", "../upload", strings.Repeat("A", 64), strings.Repeat("a", 63), strings.Repeat("a", 64) + "/x", strings.Repeat("g", 64)} {
		_, err := c.DownloadBlob(context.Background(), d)
		require.Error(t, err, "%q", d)
	}
	require.False(t, called)
}
