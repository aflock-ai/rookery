// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// checkWorkingDir refuses a --workingdir that is not a directory before any
// attestor runs. Without it the child's chdir fails inside exec, and Go
// reports that as the shell being missing ("fork/exec /usr/bin/bash: no such
// file or directory"), which names the wrong file (#14943).
func checkWorkingDir(dir string) error {
	if dir == "" {
		return nil
	}
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("--workingdir %q does not exist; create it before the run", dir)
	case err != nil:
		return fmt.Errorf("--workingdir %q: %w", dir, err)
	case !info.IsDir():
		return fmt.Errorf("--workingdir %q is not a directory", dir)
	}
	return nil
}
