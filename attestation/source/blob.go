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

	"github.com/aflock-ai/rookery/attestation/archivista"
)

// BlobFetcher is a source that can also serve a sidecar as a raw,
// content-addressed blob: the exact bytes a signed predicate binds by sha256,
// with no envelope around them (docs/design/planned/cilock-attestation-sidecar.md,
// 5.2-5.3). A lookup that finds one never trusts it: ReadBlob hashes it first.
type BlobFetcher interface {
	// FetchBlob streams the blob's uncompressed bytes. An error wrapping
	// ErrBlobNotFound means the store verified the blob is absent; any other
	// error means it could not be read.
	FetchBlob(ctx context.Context, sha256Hex string) (io.ReadCloser, error)
}

var (
	// ErrBlobNotFound is the one verified-absent answer.
	ErrBlobNotFound = archivista.ErrBlobNotFound
	// ErrBlobMismatch: the bytes do not hash to the digest they were fetched by.
	ErrBlobMismatch = errors.New("sidecar blob does not hash to its digest")
	// ErrBlobTooLarge: the stream ran past the reader's byte budget.
	ErrBlobTooLarge = errors.New("sidecar blob exceeds the read budget")
)

// ReadBlob reads r to its end and returns the bytes only when there are at most
// maxBytes of them and they hash to sha256Hex. It never reads more than
// maxBytes+1 bytes, so a hostile store or a compression bomb costs at most that.
// The exact length the predicate signs is checked by the consumer that holds
// the signed reference (SkeletonDecoder.HydrateTrace for a trace).
func ReadBlob(r io.Reader, sha256Hex string, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, ErrBlobTooLarge
	}
	h := sha256.New()
	var buf bytes.Buffer
	n, err := io.Copy(io.MultiWriter(&buf, h), io.LimitReader(r, int64(maxBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("read sidecar blob: %w", err)
	}
	if n > int64(maxBytes) {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrBlobTooLarge, maxBytes)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sha256Hex {
		return nil, fmt.Errorf("%w: hashes to %s, fetched as %s", ErrBlobMismatch, got, sha256Hex)
	}
	return buf.Bytes(), nil
}

// errNoBlobSource: nothing in the source tree serves blobs. It is an answer
// (there is no blob to find), so a miss behind it may be remembered.
var errNoBlobSource = errors.New("no source serves sidecar blobs")

// fetchBlob returns the verified blob from src. A source that wraps others is
// walked one sub-source at a time, and each candidate is read and hashed
// before the next is asked, so a corrupt or failing first source never hides
// a later one that holds the right bytes.
//
// The error answers (blobAnswered) when every source said it does not hold the
// blob, and is a read error when any source could not answer and none held it.
func fetchBlob(ctx context.Context, src Sourcer, sha256Hex string, maxBytes int) ([]byte, error) {
	switch s := src.(type) {
	case *MultiSource:
		return fetchBlobFromEach(ctx, s.sources, sha256Hex, maxBytes)
	case *RecordingSource:
		// A blob is not an envelope, so it is not recorded into the bundle.
		return fetchBlob(ctx, s.inner, sha256Hex, maxBytes)
	case BlobFetcher:
		rc, err := s.FetchBlob(ctx, sha256Hex)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rc.Close() }()
		return ReadBlob(rc, sha256Hex, maxBytes)
	default:
		return nil, errNoBlobSource
	}
}

func fetchBlobFromEach(ctx context.Context, sources []Sourcer, sha256Hex string, maxBytes int) ([]byte, error) {
	var readErr error
	answer := errNoBlobSource
	for _, sub := range sources {
		body, err := fetchBlob(ctx, sub, sha256Hex, maxBytes)
		switch {
		case err == nil:
			return body, nil
		case blobAnswered(err):
			if !errors.Is(err, errNoBlobSource) {
				answer = err
			}
		case readErr == nil:
			readErr = err
		}
	}
	if readErr != nil {
		return nil, readErr
	}
	return nil, answer
}

// blobAnswered reports whether err is a store answering about its contents
// (it does not hold these bytes) rather than failing to be read.
func blobAnswered(err error) bool {
	return errors.Is(err, ErrBlobNotFound) || errors.Is(err, ErrBlobMismatch) ||
		errors.Is(err, ErrBlobTooLarge) || errors.Is(err, errNoBlobSource)
}

// FetchBlob implements BlobFetcher over Archivista's blob route.
func (s *ArchivistaSource) FetchBlob(ctx context.Context, sha256Hex string) (io.ReadCloser, error) {
	return s.client.DownloadBlob(ctx, sha256Hex)
}
