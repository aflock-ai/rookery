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

//go:build unix

package lockfiles

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

// TestAttest_FIFOLockfileFailsWithoutBlocking: a FIFO named go.sum with no
// writer is refused as not a regular file, and the open does not wait for a
// writer that never comes.
func TestAttest_FIFOLockfileFailsWithoutBlocking(t *testing.T) {
	ws := t.TempDir()
	require.NoError(t, syscall.Mkfifo(filepath.Join(ws, "go.sum"), 0o600))

	done := make(chan error, 1)
	go func() {
		ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(ws))
		if err != nil {
			done <- err
			return
		}
		done <- (&Attestor{}).Attest(ctx)
	}()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "not a regular file")
	case <-time.After(10 * time.Second):
		t.Fatal("Attest blocked opening a FIFO named go.sum")
	}
}
