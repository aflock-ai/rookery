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

//go:build darwin

// jade:ring local

package sbcheck

import (
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
)

// fileCDHash is the cdhash of the executable at p, as the kernel computes it.
func fileCDHash(t *testing.T, p string) string {
	t.Helper()
	f, err := os.Open(p) // #nosec G304 -- a test's own executable
	require.NoError(t, err)
	defer f.Close()
	st, err := f.Stat()
	require.NoError(t, err)
	h, err := ImageCDHash(f, st.Size())
	require.NoError(t, err)
	return h
}

// csops on a live pid names the image it runs, the same cdhash ImageCDHash
// computes from the file: this test binary, signed ad hoc by Go's linker.
func TestProcessCDHashIsTheRunningImage(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	got, err := ProcessCDHash(os.Getpid())
	require.NoError(t, err)
	require.Equal(t, fileCDHash(t, self), got)
	st, err := ProcessStatus(os.Getpid())
	require.NoError(t, err)
	require.NotZero(t, st&CSValid, "a running signed image is valid")
}

// A pid with no process is an error, never an empty or zero cdhash.
func TestProcessCDHashRefusesADeadPid(t *testing.T) {
	c := exec.Command("/usr/bin/true")
	require.NoError(t, c.Run())
	_, err := ProcessCDHash(c.Process.Pid) // reaped by Run
	require.Error(t, err)
	_, err = ProcessStatus(c.Process.Pid)
	require.Error(t, err)
	_, err = ProcessCDHash(0)
	require.Error(t, err, "pid 0 would be csops's own caller")
}
