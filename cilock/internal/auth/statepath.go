package auth

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const stateDirectoryEnv = "CILOCK_STATE_DIR"

func isolatedStateEnabled() bool {
	_, present := os.LookupEnv(stateDirectoryEnv)
	return present
}

// Explicit state is an isolation boundary, including when its value is invalid.
// Require an existing canonical private directory rather than creating a path
// through symlinks or silently consulting another credential store on failure.
func cilockStateDirectory() (string, error) {
	dir, explicit := os.LookupEnv(stateDirectoryEnv)
	if !explicit {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", fmt.Errorf("resolve user config dir: %w", err)
		}
		return filepath.Join(base, "cilock"), nil
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || strings.ContainsFunc(dir, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", fmt.Errorf("CILOCK_STATE_DIR must name an existing canonical absolute private directory")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || !privateDirectoryMode(info.Mode()) {
		return "", fmt.Errorf("CILOCK_STATE_DIR must be an existing 0700 directory, not a symlink")
	}
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil || canonical != dir {
		return "", fmt.Errorf("CILOCK_STATE_DIR must not traverse symlinks")
	}
	// Windows has no owner-only mode to check; its DACL is the access control
	// (#11672). A no-op on every other platform.
	if err := checkStateDirectoryACL(dir); err != nil {
		return "", err
	}
	return dir, nil
}

// privateDirectoryMode reports whether mode is an owner-only directory. Windows
// reports 0777 for every directory: the mode bits carry no access control there
// (the directory's ACL does, and Go's os.FileMode cannot express it), so
// requiring 0700 made CILOCK_STATE_DIR unusable on Windows (#11662). The other
// checks (absolute, canonical, a real directory and not a symlink) still apply,
// and checkStateDirectoryACL verifies the DACL in the mode's place (#11672).
func privateDirectoryMode(mode os.FileMode) bool {
	if runtime.GOOS == goosWindows {
		return true
	}
	return mode.Perm()&0o077 == 0 && mode.Perm()&0o700 == 0o700
}
