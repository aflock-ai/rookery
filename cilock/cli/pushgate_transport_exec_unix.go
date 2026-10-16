// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build !windows

package cli

import (
	"errors"
	"os/exec"
	"syscall"
)

// execGitRemoteHelper replaces this process with git's own transport, so git
// speaks the remote-helper protocol to git remote-https directly. git puts its
// exec path first on the PATH a remote helper inherits, so this finds the git
// that started the push.
func execGitRemoteHelper(argv, env []string) error {
	git, err := exec.LookPath(gitProgram)
	if err != nil {
		return errors.New("git is not on PATH; nothing was sent")
	}
	if err := syscall.Exec(git, argv, env); err != nil { //nolint:gosec // G204: git's own http transport for the URL git handed this helper
		return errors.New("could not start git's http transport; nothing was sent")
	}
	return nil
}
