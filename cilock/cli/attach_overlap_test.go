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

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/ociattach"
	"github.com/stretchr/testify/require"
)

// Two re-verifiers can run at once (the Actions workflow and the in-cluster CronJob, each with --replace). The
// property that makes that safe, stated in attach.go ("a slower job holding an older verdict can never remove a
// newer one"): whatever the interleaving, the newest verdict is still attached when both finish, and nothing
// attached is anything but a verdict one of the runs made. Over the referrers route, which has many writers;
// the cosign-att route is one writer per image and is not claimed here.
func TestAttachReplaceOverlapNeverRemovesTheNewestVerdict(t *testing.T) {
	const runs = 8
	for i := 0; i < runs; i++ {
		ref, h := pushTestImage(t, true)
		var paths []string
		var envs []dsse.Envelope
		for j := 0; j < 3; j++ { // each is signed after the one before it, so its timeVerified is later
			p, env, _, _ := writeVSA(t, h, "PASSED")
			paths = append(paths, p)
			envs = append(envs, env)
		}
		var wg sync.WaitGroup
		errs := make([]error, len(paths))
		for j := range paths {
			wg.Add(1)
			go func(j int) {
				defer wg.Done()
				errs[j] = executeCmd("attach", ref, "--envelope", paths[j], "--replace")
			}(j)
		}
		wg.Wait()
		// The newest verdict is never superseded, so its writer always confirms. An older writer can lose the
		// race: a newer --replace prunes its referrer between its write and its read-back, and it then reports
		// ErrNotConfirmed rather than success for a referrer that is gone (the contract
		// TestConcurrentReplacesLeaveTheNewestAndFailTheOther pins in ociattach). Any other error is a failure.
		require.NoError(t, errs[len(errs)-1], "run %d: the newest writer", i)
		for j, err := range errs[:len(errs)-1] {
			if err != nil {
				require.ErrorIs(t, err, ociattach.ErrNotConfirmed, "run %d writer %d", i, j)
			}
		}

		out := t.TempDir()
		require.NoError(t, executeCmd("download", ref, "--outdir", out))
		files, err := os.ReadDir(out)
		require.NoError(t, err)
		require.NotEmpty(t, files, "run %d: every VSA was removed", i)
		newest := false
		for _, f := range files {
			b, err := os.ReadFile(filepath.Join(out, f.Name()))
			require.NoError(t, err)
			var got dsse.Envelope
			require.NoError(t, json.Unmarshal(b, &got))
			known := false
			for j, env := range envs {
				if bytes.Equal(got.Payload, env.Payload) {
					known = true
					if j == len(envs)-1 {
						newest = true
					}
				}
			}
			require.True(t, known, "run %d: attached an envelope none of the writers made", i)
		}
		require.True(t, newest, "run %d: the newest verdict was removed by an overlapping --replace", i)
	}
}
