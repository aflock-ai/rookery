// Copyright 2026 TestifySec, Inc.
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

package nix

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// nix32 is Nix's base-32 alphabet: digits and lowercase letters without e, o, u, t.
const nix32 = "0123456789abcdfghijklmnpqrsvwxyz"

const sha256Len = 32

// encodeNix32 is Nix's base-32 text of a hash: the most significant 5-bit
// group first, reading the bytes as a little-endian bit string.
func encodeNix32(h []byte) string {
	n := (len(h)*8-1)/5 + 1
	out := make([]byte, 0, n)
	for k := n - 1; k >= 0; k-- {
		b := k * 5
		i, j := b/8, b%8
		c := uint(h[i]) >> uint(j)
		if i < len(h)-1 {
			c |= uint(h[i+1]) << uint(8-j)
		}
		out = append(out, nix32[c&0x1f])
	}
	return string(out)
}

// decodeNix32 is the inverse of encodeNix32 for a sha256.
func decodeNix32(s string) ([]byte, error) {
	const size = sha256Len
	if want := (size*8-1)/5 + 1; len(s) != want {
		return nil, fmt.Errorf("base-32 hash %q: %d characters, want %d", s, len(s), want)
	}
	h := make([]byte, size)
	for k := 0; k < len(s); k++ {
		c := s[len(s)-k-1]
		d := strings.IndexByte(nix32, c)
		if d < 0 {
			return nil, fmt.Errorf("base-32 hash %q: character %q is not in the alphabet", s, c)
		}
		b := k * 5
		i, j := b/8, b%8
		h[i] |= byte(uint(d) << uint(j)) //nolint:gosec // G115: the low 8 bits are the intent
		if i < size-1 {
			h[i+1] |= byte(uint(d) >> uint(8-j)) //nolint:gosec // G115: d is below 32, so the shift fits a byte
		} else if uint(d)>>uint(8-j) != 0 {
			return nil, fmt.Errorf("base-32 hash %q: the last character has bits past the end of the hash", s)
		}
	}
	return h, nil
}

// parseNarHash reads the sha256 Nix reports for a store path, in any of the
// spellings the nix tools print: "sha256:<nix base-32>", "sha256:<hex>",
// "sha256:<base64>" and the SRI form "sha256-<base64>". It returns the
// lowercase hex of the digest.
func parseNarHash(s string) (string, error) {
	s = strings.TrimSpace(s)
	var body string
	switch {
	case strings.HasPrefix(s, "sha256:"):
		body = strings.TrimPrefix(s, "sha256:")
	case strings.HasPrefix(s, "sha256-"):
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, "sha256-"))
		if err != nil || len(raw) != sha256Len {
			return "", fmt.Errorf("hash %q: not a sha256 SRI string", s)
		}
		return hex.EncodeToString(raw), nil
	default:
		return "", fmt.Errorf("hash %q: not a sha256 hash", s)
	}
	switch len(body) {
	case 64: // hex
		raw, err := hex.DecodeString(body)
		if err != nil {
			return "", fmt.Errorf("hash %q: %w", s, err)
		}
		return hex.EncodeToString(raw), nil
	case 52: // nix base-32
		raw, err := decodeNix32(body)
		if err != nil {
			return "", err
		}
		return hex.EncodeToString(raw), nil
	case 44: // base64 with padding
		raw, err := base64.StdEncoding.DecodeString(body)
		if err != nil || len(raw) != sha256Len {
			return "", fmt.Errorf("hash %q: not a sha256 base64 string", s)
		}
		return hex.EncodeToString(raw), nil
	}
	return "", fmt.Errorf("hash %q: length %d is not a sha256 spelling", s, len(body))
}
