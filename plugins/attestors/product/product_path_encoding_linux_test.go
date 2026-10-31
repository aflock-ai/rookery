// jade:ring local
// Copyright 2026 The Rookery Contributors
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

//go:build linux

package product

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

// Both Linux tracers record a path in commandrun's sanitized form (an
// invalid UTF-8 byte as \xHH, every backslash doubled), so the product
// inventory keys the trace hands this attestor are not names on disk
// when they carry an escape. The attestor must stat and hash the raw name
// the key stands for, or a product whose name needs escaping is dropped
// as gone at exit. The wire forms are the ones ebpf.SanitizePath documents.
func TestFromCaptureEntries_StatsAndHashesTheRawNameOfAnEscapedKey(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ raw, wire string }{
		{"\xff\xfe\xc3\x28nonutf8", `\xFF\xFE\xC3(nonutf8`},
		{"a\\b", `a\\b`},
	} {
		raw := filepath.Join(dir, tc.raw)
		content := []byte("product named " + tc.wire)
		require.NoError(t, os.WriteFile(raw, content, 0o644))
		key := filepath.Join(dir, tc.wire)

		out := fromCaptureEntries(map[string]attestation.CaptureEntry{key: {Digest: nil, Source: "trace-write-only"}}, true)

		prod, ok := out[key]
		require.True(t, ok, "%q: a surviving product whose recorded name carries an escape was dropped as gone", tc.wire)
		require.NotNil(t, prod.Digest, "%q: the survivor was not hashed", tc.wire)
		sum := sha256.Sum256(content)
		require.Equal(t, hex.EncodeToString(sum[:]), prod.Digest[cryptoutil.DigestValue{Hash: crypto.SHA256}],
			"%q: the digest is not of the file the recorded name stands for", tc.wire)
		require.NotEqual(t, mimeTypeUnknown, prod.MimeType, "%q: the mime type was not read from the raw name", tc.wire)
	}
}
