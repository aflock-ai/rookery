// jade:ring local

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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

// sha256 of the empty string, and its spelling in Nix's base-32 as it appears
// in nixpkgs (for example in fetchurl hashes of empty files). The base-32 text
// was produced by an independent Python encoder and matches the published one.
const (
	emptyHex   = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	emptyNix32 = "0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73"
)

func TestNix32KnownVector(t *testing.T) {
	raw, _ := hex.DecodeString(emptyHex)
	require.Equal(t, emptyNix32, encodeNix32(raw))
	back, err := decodeNix32(emptyNix32)
	require.NoError(t, err)
	require.Equal(t, raw, back)
}

func TestNix32RoundTrip(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 500; i++ {
		raw := make([]byte, 32)
		_, _ = r.Read(raw)
		back, err := decodeNix32(encodeNix32(raw))
		require.NoError(t, err)
		require.Equal(t, raw, back)
	}
}

func TestNix32Rejects(t *testing.T) {
	_, err := decodeNix32(emptyNix32[:51])
	require.Error(t, err)
	_, err = decodeNix32("e" + emptyNix32[1:]) // e is not in the alphabet
	require.Error(t, err)
	// The first character carries only 1 bit of a 256-bit hash; larger values overflow.
	_, err = decodeNix32("z" + emptyNix32[1:])
	require.Error(t, err)
}

func TestParseNarHashSpellings(t *testing.T) {
	raw, _ := hex.DecodeString(emptyHex)
	for name, in := range map[string]string{
		"nix32":  "sha256:" + emptyNix32,
		"hex":    "sha256:" + emptyHex,
		"b64":    "sha256:" + base64.StdEncoding.EncodeToString(raw),
		"sri":    "sha256-" + base64.StdEncoding.EncodeToString(raw),
		"spaces": "  sha256:" + emptyNix32 + "\n",
	} {
		got, err := parseNarHash(in)
		require.NoError(t, err, name)
		require.Equal(t, emptyHex, got, name)
	}
	for _, bad := range []string{"", "sha512:" + emptyHex, "sha256:abc", "md5:" + emptyHex, "sha256-AAAA", emptyHex} {
		_, err := parseNarHash(bad)
		require.Error(t, err, bad)
	}
	// And the sha256 helper agrees with the stdlib.
	sum := sha256.Sum256(nil)
	require.Equal(t, emptyHex, hex.EncodeToString(sum[:]))
}
