//go:build !windows

package nodeenroll

import (
	"fmt"
	"os"
)

// checkPrivatePath: p is not a symlink and no group or other bit is set.
func checkPrivatePath(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s (mode %v) must be a non-symlink private to its owner (0700 dir, 0600 file)", p, fi.Mode())
	}
	return nil
}

// mkdirPrivate makes dir and its parents; dir itself is 0700.
func mkdirPrivate(dir string) error { return os.MkdirAll(dir, 0o700) }

// checkStateAncestors judges nothing on Unix, where mkdirPrivate judges no
// ancestor either: the node's state lives under root-owned /var/lib.
func checkStateAncestors(string) error { return nil }
