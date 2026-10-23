// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package archivista

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
)

// A sidecar blob is the raw bytes a signed predicate binds by sha256 and
// length: a command-run trace body or a file inventory, with no DSSE envelope
// around it (docs/design/planned/cilock-attestation-sidecar.md, 5.2-5.3). The
// store keys it by that digest, so the route is content addressed.

// ErrBlobNotFound is the store saying the blob is absent (HTTP 404). It is the
// only error a caller may read as "verified absent"; every other error means
// the blob could not be read.
var ErrBlobNotFound = errors.New("archivista: sidecar blob not found")

var blobDigestRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// DownloadBlob opens the sidecar blob whose uncompressed bytes hash to
// sha256Hex. The stream is the uncompressed bytes; it is NOT verified here.
// The caller bounds and hashes it (source.ReadBlob), because only the caller
// knows the signed reference the bytes must match.
func (c *Client) DownloadBlob(ctx context.Context, sha256Hex string) (io.ReadCloser, error) {
	if !blobDigestRe.MatchString(sha256Hex) {
		return nil, fmt.Errorf("archivista blob: %q is not a lowercase sha256 hex digest", sha256Hex)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url+"/v1/blobs/sha256/"+sha256Hex, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	if err := c.applyHeaders(req); err != nil {
		return nil, err
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("archivista blob download: %w", err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		_ = resp.Body.Close()
		return nil, ErrBlobNotFound
	default:
		defer func() { _ = resp.Body.Close() }()
		return nil, &StatusError{
			Op:         "blob download",
			StatusCode: resp.StatusCode,
			Body:       readLimitedErrorBody(resp.Body),
			RetryAfter: resp.Header.Get("Retry-After"),
		}
	}

	// Compression is not negotiated yet (the route's zstd lands with the
	// server, design doc 7.5). Go's transport decodes a gzip reply it asked
	// for itself and clears the header; any other encoding is refused rather
	// than handed to a hash as if it were the blob.
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("archivista blob: unsupported Content-Encoding %q", enc)
	}
	return resp.Body, nil
}
