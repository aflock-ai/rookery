// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build windows

package cli

import "errors"

// execGitRemoteHelper refuses on Windows: the quoted helper path inside
// GIT_CONFIG_PARAMETERS and git-remote-pushgate.exe under Git for Windows are
// not measured yet (#11537).
func execGitRemoteHelper(_, _ []string) error {
	return errors.New("the Pushgate transport does not run on Windows yet (#11537); nothing was sent")
}
