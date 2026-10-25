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

package launchdbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// SealedAbsent is nil only when path does not exist and the account uid,
// with groups, cannot make it appear: a required denied path the node
// writes as observed-absent (rcv 2026-10-25, launch-boundary-v5-darwin.md
// section 2). lstat must say ENOENT for path itself, so a dangling link is
// present, not absent. Every directory that exists on the way, from / to
// the deepest one, must be a directory, not a link, that uid can neither
// write by owner, group or other, nor through an ACL allow entry that lets
// any account add, remove or rename an entry. A component under the deepest
// existing directory is absent too, and only that directory's writers could
// create it. Any other lstat error is an error: a path the node could not
// read is never absent.
//
// groups is the account's group list as the kernel holds it for the agent's
// process. macOS also grants membership through opendirectoryd, for a group
// nested in another, that the list does not show (Codex on #15577). So a
// group-writable directory whose group is not in the list is checked with
// the directory service too, and a lookup that fails refuses
// (macos-es-observer.md section 13.4).
func SealedAbsent(path string, uid int, groups []int) error {
	if err := canonical(path); err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s exists", path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s: %w", path, err)
	}
	cur := "/"
	for _, c := range append([]string{""}, splitPath(path)...) {
		next := filepath.Join(cur, c)
		fi, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", next, err)
		}
		if next != chainTop && strings.HasPrefix(chainTop, strings.TrimSuffix(next, "/")+"/") {
			cur = next // above a test's base
			continue
		}
		if err := sealedDir(next, fi, uid, groups); err != nil {
			return err
		}
		cur = next
	}
	return fmt.Errorf("%s: walked past its last component", path) // unreachable: the path itself is absent
}

// groupMember is whether uid is in gid as macOS resolves it: dsmemberutil
// asks opendirectoryd (mbr_check_membership), nested groups included. Go has
// no call for it without cgo. Off a Mac there is no resolver, so it errors
// and a group-writable directory is never sealed. A variable so tests set it.
var groupMember = func(uid int, gid uint32) (bool, error) {
	if runtime.GOOS != "darwin" {
		return false, errors.New("no group membership resolver off a Mac")
	}
	out, err := exec.Command("/usr/bin/dsmemberutil", "checkmembership", "-u", strconv.Itoa(uid), "-g", strconv.FormatUint(uint64(gid), 10)).Output() // #nosec G204 -- fixed binary, numeric arguments
	if err != nil {
		return false, err
	}
	switch strings.TrimSpace(string(out)) {
	case "user is a member of the group":
		return true, nil
	case "user is not a member of the group":
		return false, nil
	}
	return false, fmt.Errorf("dsmemberutil: unexpected answer %q", out)
}

func sealedDir(d string, fi os.FileInfo, uid int, groups []int) error {
	st, ok := statOf(fi)
	mode := fi.Mode().Perm()
	switch {
	case fi.Mode().Type() == os.ModeSymlink:
		return fmt.Errorf("%s is a link", d)
	case !fi.IsDir():
		return fmt.Errorf("%s is a %v, not a directory", d, fi.Mode().Type())
	case !ok:
		return fmt.Errorf("%s: no owner", d)
	case int(st.Uid) == uid:
		return fmt.Errorf("%s is owned by uid %d, which can make the path", d, uid)
	case mode&0o002 != 0:
		return fmt.Errorf("%s mode %v: anyone can make the path", d, fi.Mode())
	case mode&0o020 != 0 && slices.Contains(groups, int(st.Gid)):
		return fmt.Errorf("%s mode %v: group %d, which uid %d is in, can make the path", d, fi.Mode(), st.Gid, uid)
	}
	if mode&0o020 != 0 {
		in, err := groupMember(uid, st.Gid)
		if err != nil || in {
			return fmt.Errorf("%s mode %v: group %d may hold uid %d (directory service: member %t, %v)", d, fi.Mode(), st.Gid, uid, in, err)
		}
	}
	acl, err := dirACL(d)
	if err != nil {
		return fmt.Errorf("%s: reading its ACL: %w", d, err)
	}
	if grant := aclGrant(acl, aclChanges); grant != "" {
		return fmt.Errorf("%s has an ACL entry that lets an account change it: %s", d, grant)
	}
	return nil
}
