// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package blobaddr computes the content address of an attestation sidecar blob
// (docs/design/planned/cilock-attestation-sidecar.md, 5.2):
//
//	PAE(type, body) = "BLOBv1" SP LEN(type) SP type SP LEN(body) SP body
//	address         = lowercase hex of sha256(PAE(type, body))
//
// It is DSSE's pre-authentication encoding with its own prefix. The length
// fields frame both values, so no two (type, body) pairs share an encoding,
// and the prefix keeps every encoding distinct from a DSSE signing input. The
// producer, the verifier and the store all compute addresses here, so they
// cannot disagree.
package blobaddr

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strconv"
)

const (
	// Prefix is the PAE's literal first field.
	Prefix = "BLOBv1"
	// maxTypeLen bounds a media type.
	maxTypeLen = 200
)

// Media types of the sidecar kinds (design doc 5.7).
const (
	TypeCommandRunTrace  = "application/vnd.aflock.command-run-trace.v1+json"
	TypeFileInventory    = "application/vnd.aflock.file-inventory.v1+json"
	TypeMaterialManifest = "application/vnd.aflock.material-manifest.v1+json"
)

// ErrInvalidType: the media type is empty, too long, or uses a byte outside
// [a-z0-9.+/-].
var ErrInvalidType = errors.New("blobaddr: invalid media type")

// ValidateType checks a media type's syntax.
func ValidateType(t string) error {
	if t == "" || len(t) > maxTypeLen {
		return ErrInvalidType
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '+' && c != '/' && c != '-' {
			return ErrInvalidType
		}
	}
	return nil
}

// Header is the PAE up to and including the space before the body.
func Header(t string, bodyLen int64) ([]byte, error) {
	if err := ValidateType(t); err != nil {
		return nil, err
	}
	if bodyLen < 0 {
		return nil, fmt.Errorf("blobaddr: negative body length %d", bodyLen)
	}
	h := make([]byte, 0, len(Prefix)+len(t)+32)
	h = append(h, Prefix...)
	h = append(h, ' ')
	h = strconv.AppendInt(h, int64(len(t)), 10)
	h = append(h, ' ')
	h = append(h, t...)
	h = append(h, ' ')
	h = strconv.AppendInt(h, bodyLen, 10)
	h = append(h, ' ')
	return h, nil
}

// PAE returns the full encoding. Meant for tests and small bodies; streaming
// callers use NewHasher.
func PAE(t string, body []byte) ([]byte, error) {
	h, err := Header(t, int64(len(body)))
	if err != nil {
		return nil, err
	}
	return append(h, body...), nil
}

// Address returns the address of body under type t.
func Address(t string, body []byte) (string, error) {
	h, err := NewHasher(t, int64(len(body)))
	if err != nil {
		return "", err
	}
	_, _ = h.Write(body)
	return h.Sum()
}

// Hasher computes an address as the body streams through it. The body length
// is declared up front, because the PAE places it before the body; Sum
// refuses when the written count differs.
type Hasher struct {
	h        hash.Hash
	declared int64
	written  int64
}

// NewHasher starts an address for a body of exactly bodyLen bytes of type t.
func NewHasher(t string, bodyLen int64) (*Hasher, error) {
	hdr, err := Header(t, bodyLen)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	_, _ = h.Write(hdr)
	return &Hasher{h: h, declared: bodyLen}, nil
}

func (h *Hasher) Write(p []byte) (int, error) {
	h.written += int64(len(p))
	return h.h.Write(p)
}

// Written is the number of body bytes seen so far.
func (h *Hasher) Written() int64 { return h.written }

// ErrLengthMismatch: the body was not the declared length.
var ErrLengthMismatch = errors.New("blobaddr: body length differs from the declared length")

// Sum returns the address, or ErrLengthMismatch when the body was not the
// declared length.
func (h *Hasher) Sum() (string, error) {
	if h.written != h.declared {
		return "", fmt.Errorf("%w: declared %d, got %d", ErrLengthMismatch, h.declared, h.written)
	}
	return hex.EncodeToString(h.h.Sum(nil)), nil
}
