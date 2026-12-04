// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package platformauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// cilockStateDirEnv names cilock's state directory override
// (cilock/internal/auth statepath.go).
const cilockStateDirEnv = "CILOCK_STATE_DIR"

// CilockSession is the live person session `cilock login` stored for
// platformURL in cilock's own credential file (<state dir>/credentials.json,
// 0600 JSON: {"credentials": {<platform url>: Credential}}), or nil when there
// is none cilock itself would present: no file, no entry, no token, expired,
// or a workflow-identity marker. It lets jctl use that session, as cilock
// already reads jctl's, so a person signs in once for both tools. It never
// writes the file.
//
// The state directory is resolved as cilock resolves it. CILOCK_STATE_DIR is
// honoured only where its owner-only rule can be checked here (an existing
// 0700 absolute canonical directory, no symlink); on Windows, where cilock
// checks a DACL instead, an override is not read at all. A file other users
// can read is an error, never used.
func CilockSession(platformURL string) (*Credential, error) {
	dir, err := cilockStateDir()
	if err != nil || dir == "" {
		return nil, err
	}
	path := filepath.Join(dir, "credentials.json")
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read cilock session: %w", err)
	}
	if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return nil, fmt.Errorf("refusing cilock session file %s: not a private regular file", path)
	}
	data, err := os.ReadFile(path) //nolint:gosec // cilock's own credential file under the user's state directory
	if err != nil {
		return nil, fmt.Errorf("read cilock session: %w", err)
	}
	var store struct {
		Credentials map[string]Credential `json:"credentials"`
	}
	if err := json.Unmarshal(data, &store); err != nil {
		return nil, fmt.Errorf("parse cilock session file %s: %w", path, err)
	}
	c, ok := store.Credentials[NormalizeURL(platformURL)]
	if !ok || c.Token == "" || c.Expired() || c.AuthMode == AuthModeWorkflowOIDC {
		return nil, nil
	}
	return &c, nil
}

// cilockStateDir is cilock's state directory, "" when an override cannot be
// checked here (Windows).
func cilockStateDir() (string, error) {
	dir, explicit := os.LookupEnv(cilockStateDirEnv)
	if !explicit {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", fmt.Errorf("resolve user config dir: %w", err)
		}
		return filepath.Join(base, "cilock"), nil
	}
	if runtime.GOOS == "windows" {
		return "", nil
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || strings.ContainsFunc(dir, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", fmt.Errorf("%s must name an existing canonical absolute private directory", cilockStateDirEnv)
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s must be an existing 0700 directory, not a symlink", cilockStateDirEnv)
	}
	if canonical, err := filepath.EvalSymlinks(dir); err != nil || canonical != dir {
		return "", fmt.Errorf("%s must not traverse symlinks", cilockStateDirEnv)
	}
	return dir, nil
}
