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

package cilockd

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"
)

// ApplyNode executes a Dir or File step. It creates the entry when absent,
// then opens it with O_NOFOLLOW and sets owner and mode on that descriptor,
// so the operation lands on the entry itself or not at all: a symlink at the
// path refuses, a non-directory where a directory belongs refuses, and a
// regular file with a second name (a hard link to something else) refuses,
// because adopting it would chown that other file. The parent must already be
// one no other account can write; the plan checks it first (SafeDir) or
// creates it as an earlier Dir step.
func ApplyNode(s Step) error {
	n, dir := s.Dir, true
	if n == nil {
		n, dir = s.File, false
	}
	if n == nil {
		return fmt.Errorf("cilockd: %q is not a directory or file step", s.String())
	}
	uid, gid, err := lookupOwner(n.Owner)
	if err != nil {
		return err
	}
	f, err := openNode(n.Path, dir)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case dir && !fi.IsDir():
		return unsafePath(n.Path, "is not a directory")
	case !dir && !fi.Mode().IsRegular():
		return unsafePath(n.Path, "is not a regular file")
	case !dir && (!ok || st.Nlink != 1):
		return unsafePath(n.Path, "has a second name (a hard link to another file)")
	}
	if err := f.Chown(uid, gid); err != nil {
		return err
	}
	return f.Chmod(os.FileMode(n.Mode) & os.ModePerm)
}

// openNode opens path without following a final symlink, creating it first
// when it does not exist. ELOOP from O_NOFOLLOW is the planted-link case.
func openNode(path string, dir bool) (*os.File, error) {
	if dir {
		if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0) //nolint:gosec // a plan path from the compiled-in layout, opened without following a link
		return f, linkRefusal(path, err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600) //nolint:gosec // a plan path from the compiled-in layout, opened without following a link
	return f, linkRefusal(path, err)
}

func linkRefusal(path string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, syscall.ELOOP):
		return unsafePath(path, "is a symlink")
	case errors.Is(err, syscall.ENOTDIR):
		return unsafePath(path, "is not a directory")
	}
	return err
}

// lookupOwner resolves "user:group" by name, or by number when a field is
// all digits. Anything it cannot resolve is an error, never a default owner.
func lookupOwner(owner string) (uid, gid int, err error) {
	u, g, ok := strings.Cut(owner, ":")
	if !ok || u == "" || g == "" {
		return 0, 0, fmt.Errorf("cilockd: owner %q is not user:group", owner)
	}
	if uid, err = resolveID(u, func(s string) (string, error) {
		acct, err := user.Lookup(s)
		if err != nil {
			return "", err
		}
		return acct.Uid, nil
	}); err != nil {
		return 0, 0, err
	}
	gid, err = resolveID(g, func(s string) (string, error) {
		grp, err := user.LookupGroup(s)
		if err != nil {
			return "", err
		}
		return grp.Gid, nil
	})
	return uid, gid, err
}

func resolveID(s string, byName func(string) (string, error)) (int, error) {
	if n, err := strconv.Atoi(s); err == nil && n >= 0 {
		return n, nil
	}
	id, err := byName(s)
	if err != nil {
		return 0, fmt.Errorf("cilockd: no account %q: %w", s, err)
	}
	return strconv.Atoi(id)
}
