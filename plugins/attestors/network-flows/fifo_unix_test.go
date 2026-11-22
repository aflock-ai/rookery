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

package networkflows

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Review round 2 (ta-a2), suggestion: a FIFO pod snapshot with no writer is
// refused before the open, which would block.
func TestFIFOPodSnapshotIsRefusedWithoutBlocking(t *testing.T) {
	dir := writeLog(t, pktHeader, line("10.0.1.5", "10.0.9.9", 443, 7, 3))
	p := filepath.Join(t.TempDir(), "pods.fifo")
	require.NoError(t, syscall.Mkfifo(p, 0o600))
	_, err := run(t, dir, p)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a regular file")
}
