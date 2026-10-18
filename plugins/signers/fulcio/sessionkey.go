// Copyright 2026 The Aflock Authors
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

package fulcio

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
)

// maxSessionKeyBytes bounds the read; a PEM P-256 key is under 300 bytes.
const maxSessionKeyBytes = 16 << 10

// WithSessionKey makes Signer request its leaf for the ALPS 2 session key
// (docs/design/planned/alps2-linux-v5.md §3.3, B7) instead of a fresh key.
func WithSessionKey(key *ecdsa.PrivateKey) Option {
	return func(fsp *FulcioSignerProvider) {
		fsp.SessionKey = key
	}
}

// LoadSessionKey reads a PEM (SEC 1 or PKCS #8) ECDSA P-256 private key. The
// file must be regular, ours, and carry no group or other bits: a key someone
// else can read is one they can sign with. Mode and bytes come from one
// descriptor, so the file checked is the file read.
func LoadSessionKey(path string) (*ecdsa.PrivateKey, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the key file; its mode is checked below.
	if err != nil {
		return nil, fmt.Errorf("open session key: %w", err)
	}
	defer f.Close() //nolint:errcheck // read-only

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat session key: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("session key %s is not a regular file", path)
	}
	if err := checkSessionKeyOwner(fi); err != nil {
		return nil, fmt.Errorf("session key %s: %w", path, err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("session key %s has mode %04o: it is readable or writable by others; it must be 0600 or 0400", path, fi.Mode().Perm())
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxSessionKeyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read session key: %w", err)
	}
	if len(raw) > maxSessionKeyBytes {
		return nil, errors.New("session key file is too large")
	}
	return parseSessionKey(raw)
}

func parseSessionKey(raw []byte) (*ecdsa.PrivateKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("session key is not PEM")
	}
	if next, _ := pem.Decode(rest); next != nil {
		return nil, errors.New("session key file holds more than one PEM block")
	}

	var parsed any
	var err error
	switch block.Type {
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("session key PEM type %q, want EC PRIVATE KEY or PRIVATE KEY", block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("parse session key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("session key is %T, want an ECDSA P-256 key", parsed)
	}
	if key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("session key curve is %s, want P-256", key.Curve.Params().Name)
	}
	return key, nil
}
