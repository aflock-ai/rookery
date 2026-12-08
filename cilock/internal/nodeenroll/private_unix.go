//go:build !windows

package nodeenroll

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

// readStateFile reads dir/node.json after checking dir and the file are
// private (checkPrivatePath); found is false only when node.json is absent.
// Unix judges no ancestor, as mkdirPrivate does not: the node's state lives
// under root-owned /var/lib.
func readStateFile(dir string) (b []byte, found bool, err error) {
	if err = checkPrivatePath(dir); err != nil {
		return nil, false, err
	}
	p := filepath.Join(dir, stateFile)
	if err = checkPrivatePath(p); errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	} else if err != nil {
		return nil, false, err
	}
	b, err = os.ReadFile(p) // #nosec G304 -- operator-chosen state dir, mode checked above
	return b, err == nil, err
}

// writeStateFile writes a temp file (CreateTemp makes it 0600) and renames it in.
func writeStateFile(dir string, b []byte) error {
	tmp, err := os.CreateTemp(dir, ".node-*.json")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(b)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, stateFile))
}
