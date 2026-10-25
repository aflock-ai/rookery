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
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

const factSource = "node:/lstat"

// rootUID is the owner every directory above the start socket must have,
// and chainTop the directory the walk stops at. Variables only so a test,
// which cannot make root-owned directories, can name its own.
var (
	rootUID  = 0
	chainTop = "/"
)

// ReadStartSocket is the start socket's read-back (B4 darwin): its mode and
// whether its owner is euid, the node's own. It reads the socket by lstat and
// trusts that reading only because every directory from the socket's up to /,
// as named and as resolved, is root's, and neither a group, other, nor an
// ACL entry lets anyone else add, remove or rename an entry in it. So nobody
// but root (launchd) can put another socket, or another directory, at that
// name between this reading and the connect (Codex on #15392). A chain that
// is not is an error, never a fact. A socket it cannot read, or an entry that is not a
// socket, is a failed row, which B4 refuses.
func ReadStartSocket(path string, euid int) ([]nodeevidence.Fact, error) {
	if err := canonical(path); err != nil {
		return nil, fmt.Errorf("start socket: %w", err)
	}
	if err := rootOnlyChain(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("start socket: %w", err)
	}
	fi, err := os.Lstat(path)
	st, ok := statOf(fi)
	if err != nil || !ok || fi.Mode().Type() != os.ModeSocket {
		why := "not a socket"
		if err != nil {
			why = err.Error()
		}
		return []nodeevidence.Fact{
			{Fact: nodeevidence.FactStartSocketMode, Value: why, Status: nodeevidence.StatusFailed, Source: factSource},
			{Fact: nodeevidence.FactStartSocketOwnerIsNode, Value: why, Status: nodeevidence.StatusFailed, Source: factSource},
		}, nil
	}
	return []nodeevidence.Fact{
		{Fact: nodeevidence.FactStartSocketMode, Value: fmt.Sprintf("%04o", fi.Mode().Perm()), Status: nodeevidence.StatusObserved, Source: factSource},
		{Fact: nodeevidence.FactStartSocketOwnerIsNode, Value: fmt.Sprint(int(st.Uid) == euid), Status: nodeevidence.StatusObserved, Source: factSource},
	}, nil
}

func statOf(fi os.FileInfo) (*syscall.Stat_t, bool) {
	if fi == nil {
		return nil, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return st, ok
}

// rootOnlyChain resolves dir one component at a time, as the kernel will
// when Start connects, and checks every entry it passes: each directory
// from / down, every symlink, and every directory and symlink that link's
// target passes through (Codex on #15392). A symlink must be root's; a
// directory root's, writable by root alone, with no ACL allow entry that
// lets another account change its entries. So no entry the connect will
// follow can be swapped by anyone but root. Entries above chainTop are not
// checked (a test's base); in a node chainTop is /.
func rootOnlyChain(dir string) error { return ownedChain(dir, nil) }

// ownedChain is rootOnlyChain where an entry owned by an account in also is
// trusted as root's is.
func ownedChain(dir string, also []int) error {
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("directory %s is not absolute", dir)
	}
	rest := splitPath(dir)
	cur := "/"
	for hops := 0; len(rest) > 0; {
		next := filepath.Join(cur, rest[0])
		if err := checkUnder(next, also); err != nil {
			return err
		}
		fi, err := os.Lstat(next)
		if err != nil {
			return fmt.Errorf("directory %s: %w", next, err)
		}
		if fi.Mode().Type() != os.ModeSymlink {
			cur, rest = next, rest[1:]
			continue
		}
		if hops++; hops > maxLinks {
			return fmt.Errorf("directory %s: more than %d links", dir, maxLinks)
		}
		target, err := os.Readlink(next)
		if err != nil {
			return fmt.Errorf("directory %s: %w", next, err)
		}
		if filepath.IsAbs(target) {
			cur = "/"
		}
		rest = append(splitPath(target), rest[1:]...)
	}
	return checkUnder(cur, also)
}

// canonical refuses a path that is not absolute and already clean. The
// socket is read and connected by the path as given, so the path checked
// must be that path: filepath.Dir cleans "link/.." to the link's parent,
// while the kernel resolves it through the link's target (Codex on #15392).
func canonical(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("path %q: want an absolute, clean path", path)
	}
	return nil
}

// maxLinks bounds the walk as the kernel bounds a lookup (MAXSYMLINKS).
const maxLinks = 32

func splitPath(p string) []string {
	out := []string{}
	for _, c := range strings.Split(p, "/") {
		if c != "" && c != "." {
			out = append(out, c)
		}
	}
	return out
}

// checkUnder checks one entry the walk reached, unless it is an ancestor of
// chainTop (a test's base sits under /tmp, which anyone can write); every
// other entry, inside chainTop or not, is checked. A ".." is resolved
// lexically against the walk's current directory, which is already the
// physical one, links replaced.
func checkUnder(p string, also []int) error {
	p = filepath.Clean(p)
	if p != chainTop && (p == "/" || strings.HasPrefix(chainTop, p+"/")) {
		return nil
	}
	return ownedEntry(p, also)
}

// trusted: uid is root's, or one of also.
func trusted(uid uint32, also []int) bool {
	return int(uid) == rootUID || slices.Contains(also, int(uid))
}

func ownedEntry(d string, also []int) error {
	fi, err := os.Lstat(d)
	st, ok := statOf(fi)
	switch {
	case err != nil:
		return fmt.Errorf("directory %s: %w", d, err)
	case !ok || !trusted(st.Uid, also):
		if len(also) > 0 {
			return fmt.Errorf("path %s is not root's or the node's", d)
		}
		return fmt.Errorf("path %s is not root's", d)
	case fi.Mode().Type() == os.ModeSymlink:
		return nil
	case !fi.IsDir() || fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("directory %s mode %v: want a directory writable by its owner alone", d, fi.Mode())
	}
	acl, err := dirACL(d)
	if err != nil {
		return fmt.Errorf("directory %s: reading its ACL: %w", d, err)
	}
	if grant := aclGrant(acl, aclChanges); grant != "" {
		return fmt.Errorf("directory %s has an ACL entry that lets another account change it: %s", d, grant)
	}
	return nil
}

// aclChanges are the ACL permissions that let an account add, remove or
// rename an entry in a directory, or take the directory's control.
var aclChanges = []string{"add_file", "add_subdirectory", "delete_child", "delete", "writesecurity", "chown"}

// aclGrant returns the first allow entry in an `ls -lde` ACL listing that
// grants any of aclChanges, or "". Deny entries narrow access and pass.
func aclGrant(listing string, changes []string) string {
	for _, line := range strings.Split(listing, "\n") {
		_, entry, ok := strings.Cut(line, ": ")
		if !ok || !strings.Contains(entry, " allow ") {
			continue
		}
		perms := entry[strings.Index(entry, " allow ")+len(" allow "):]
		for _, p := range strings.Split(perms, ",") {
			if slices.Contains(changes, strings.TrimSpace(p)) {
				return strings.TrimSpace(line)
			}
		}
	}
	return ""
}

// Start connects to the box's start socket, which is what makes launchd
// start the job (M1). launchd makes the socket some time after bootstrap
// returns, so a missing socket or a refused connect is retried every poll
// until within has passed; any other error, or the bound, fails. The caller
// holds the connection until it has read the job back, then closes it.
func Start(ctx context.Context, path string, poll, within time.Duration) (net.Conn, error) {
	if err := canonical(path); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	var d net.Dialer
	for {
		c, err := d.DialContext(ctx, "unix", path)
		if err == nil {
			return c, nil
		}
		if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("start socket %s: %w", path, err)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("start socket %s did not accept within %s: %w", path, within, err)
		case <-time.After(poll):
		}
	}
}
