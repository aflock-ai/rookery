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
	"github.com/aflock-ai/rookery/attestation/pathenc"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/stretchr/testify/require"
)

// A Linux trace records a path in pathenc's form: "\xFF" for a byte that is
// not UTF-8, "\\" for a backslash. The product attestor used to stat and hash
// those recorded names as they stood, found nothing there, and dropped every
// product whose name needed escaping. Here the files are on disk under their
// raw names, the trace names them by the recorded ones, and each must reach
// the product set under the recorded name with the digest of its bytes.
func TestTracedProductsWithEscapedNamesAreHashedThroughTheRawName(t *testing.T) {
	ws := filepath.Join(t.TempDir(), "ws-\xff\\cwd")
	require.NoError(t, os.MkdirAll(ws, 0o755))

	names := []string{"out-\xff\xfe\xc3\x28nonutf8", "out-nl\nname", "out-\x01\x02ctl", "out-sp ace", "out-a\\b"}
	want := map[string]string{}
	writes := make([]commandrun.FileWrite, 0, len(names))
	for _, n := range names {
		raw := filepath.Join(ws, n)
		content := []byte("built " + n)
		require.NoError(t, os.WriteFile(raw, content, 0o600))
		sum := sha256.Sum256(content)
		recorded := pathenc.Recorded(raw)
		want[recorded] = hex.EncodeToString(sum[:])
		writes = append(writes, commandrun.FileWrite{Path: recorded, Bytes: len(content)})
	}

	cmd := commandrun.New(commandrun.WithTracing(true))
	cmd.Processes = []commandrun.ProcessInfo{{FileOps: &commandrun.FileActivity{Writes: writes}}}
	ctx, err := attestation.NewContext("test", []attestation.Attestor{cmd},
		attestation.WithWorkingDir(ws),
		attestation.WithCachePatternOptions(attestation.CachePatternOptions{DisableDefaults: true, DisableSystemQuery: true}))
	require.NoError(t, err)
	_ = ctx.RunAttestors() // empty Cmd: the synthetic CommandRun still lands in CompletedAttestors

	prod := New()
	require.NoError(t, prod.Attest(ctx))

	products := prod.Products()
	for recorded, digest := range want {
		p, ok := products[recorded]
		require.True(t, ok, "product %q missing; got %v", recorded, productKeys(products))
		require.Equal(t, digest, p.Digest[cryptoutil.DigestValue{Hash: crypto.SHA256}], "product %q digest", recorded)
	}
}
