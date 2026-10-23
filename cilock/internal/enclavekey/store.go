// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package enclavekey

import (
	"crypto"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/aflock-ai/rookery/cilock/internal/agentdevicekey"
)

// fileVersion is this custody's on-disk shape; a reader refuses any other.
const fileVersion = 1

// file is what lands on disk: the Enclave-wrapped key data (CryptoKit's
// dataRepresentation), which only this Mac's Enclave can use, in the same
// agent-device-key.json the TPM key uses, marked custody secure_enclave.
type file struct {
	Version   int    `json:"version"`
	Custody   string `json:"custody"`
	PublicKey []byte `json:"public_key"` // SEC1 uncompressed P-256 point
	KeyData   []byte `json:"key_data"`   // Enclave-wrapped private key
}

// Generate makes a new key in the Enclave and writes dir/agentdevicekey.FileName,
// mode 0600, refusing if the file exists: a new key is a new principal. It
// returns the public key the enrollment registers.
func Generate(h *Helper, dir string) (*ecdsa.PublicKey, error) {
	path := filepath.Join(dir, agentdevicekey.FileName)
	if _, err := os.Lstat(path); err == nil {
		return nil, agentdevicekey.ErrExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("enclavekey: read store: %w", err)
	}
	pub, keyData, err := h.Create()
	if err != nil {
		return nil, err
	}
	point, err := pub.Bytes()
	if err != nil {
		return nil, fmt.Errorf("enclavekey: %w", err)
	}
	b, err := json.Marshal(file{Version: fileVersion, Custody: Custody, PublicKey: point, KeyData: keyData})
	if err != nil {
		return nil, err
	}
	if err := agentdevicekey.WriteNew(path, b); err != nil {
		return nil, err
	}
	return pub, nil
}

// Key is a stored Enclave key reached through a running helper.
type Key struct {
	h       *Helper
	keyData []byte
	point   []byte // the stored SEC1 public key, named on every sign
	pub     *ecdsa.PublicKey
}

var _ crypto.Signer = (*Key)(nil)

// Open reads dir/agentdevicekey.FileName and asks the Enclave for the key's
// public half, which must equal the stored one. On another Mac, or after the
// Enclave's keys were reset, the helper refuses the key data.
func Open(h *Helper, dir string) (*Key, error) {
	raw, err := os.ReadFile(filepath.Clean(filepath.Join(dir, agentdevicekey.FileName)))
	if err != nil {
		return nil, fmt.Errorf("enclavekey: %w", err)
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("enclavekey: decode %s: %w", agentdevicekey.FileName, err)
	}
	if f.Version != fileVersion || f.Custody != Custody {
		return nil, fmt.Errorf("enclavekey: %s is version %d custody %q; want version %d custody %q", agentdevicekey.FileName, f.Version, f.Custody, fileVersion, Custody)
	}
	stored, err := parsePublic(f.PublicKey)
	if err != nil {
		return nil, err
	}
	pub, err := h.PublicKey(f.KeyData)
	if err != nil {
		return nil, fmt.Errorf("enclavekey: the Enclave does not take this key (a copied store, or another Mac): %w", err)
	}
	if !pub.Equal(stored) {
		return nil, errors.New("enclavekey: the Enclave's public key for the stored key data is not the stored public key")
	}
	return &Key{h: h, keyData: f.KeyData, point: f.PublicKey, pub: stored}, nil
}

// Public returns the stored P-256 public key.
func (k *Key) Public() crypto.PublicKey { return k.pub }

// Sign signs a SHA-256 digest in the Enclave and returns ASN.1 DER. The
// signature is verified against Public before it is returned, so a helper
// that answers with another key, or with garbage, fails here with its cause.
func (k *Key) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != crypto.SHA256.Size() {
		return nil, errors.New("enclavekey: the Enclave key signs SHA-256 digests only")
	}
	sig, err := k.h.sign(k.keyData, k.point, digest)
	if err != nil {
		return nil, err
	}
	if !ecdsa.VerifyASN1(k.pub, digest, sig) {
		return nil, errors.New("enclavekey: the helper's signature does not verify against this key")
	}
	return sig, nil
}
