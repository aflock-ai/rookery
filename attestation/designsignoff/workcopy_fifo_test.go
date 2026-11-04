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

//go:build !windows

package designsignoff

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A FIFO swapped in for the file after the walk must be refused, not opened
// for a read that blocks until some writer appears.
func TestWorkingCopyRefusesAFIFOSwappedInBeforeTheOpen(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "specs"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "specs/plan.md"), []byte("plan\n"), 0o600))
	onOpen(t, "specs/plan.md", func() {
		require.NoError(t, os.Remove(filepath.Join(root, "specs/plan.md")))
		require.NoError(t, syscall.Mkfifo(filepath.Join(root, "specs/plan.md"), 0o600))
	})
	done := make(chan error, 1)
	go func() {
		_, err := WorkingCopy(root, "specs/plan.md")
		done <- err
	}()
	select {
	case err := <-done:
		requireCode(t, err, CodeNotRegularFile, "fifo")
	case <-time.After(10 * time.Second):
		t.Fatal("WorkingCopy blocked opening a FIFO")
	}
}
