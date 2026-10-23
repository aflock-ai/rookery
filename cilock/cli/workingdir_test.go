// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A missing --workingdir names the directory, never the shell (#14943).
func TestCheckWorkingDirNamesTheDirectory(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, checkWorkingDir(""))
	require.NoError(t, checkWorkingDir(dir))

	missing := filepath.Join(dir, "not-yet")
	err := checkWorkingDir(missing)
	require.ErrorContains(t, err, missing)
	require.ErrorContains(t, err, "does not exist")
	require.NotContains(t, err.Error(), "bash")

	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	require.ErrorContains(t, checkWorkingDir(file), "is not a directory")
}
