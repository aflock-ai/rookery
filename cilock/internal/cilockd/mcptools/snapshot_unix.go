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

//go:build linux || darwin

package mcptools

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// notOwned is the one answer for a path that is missing, unreadable, not a
// regular file, or another user's, so a refusal never tells a caller which.
const notOwned = "is not a regular file the calling user owns"

// Snapshot is how a live tool reads a caller's file: the daemon opens the
// exact absolute path once, follows no link, checks the open file is a
// regular file the verified caller owns, and copies it through that
// descriptor into the call's private directory. The command gets the copy,
// so it never opens the caller's path as the daemon and reads what was
// checked. "..", "." and doubled separators are refused, not resolved. It
// gives up after snapshotTimeout or when ctx ends.
func Snapshot(ctx context.Context, c Caller, path, callDir string) (string, error) {
	s := snapshotter{maxBytes: maxSnapshotBytes, daemonUID: os.Geteuid(), timeout: snapshotTimeout, slots: snapshotSlots}
	return s.snapshot(ctx, c, path, callDir)
}

func (s *snapshotter) snapshot(ctx context.Context, c Caller, path, callDir string) (string, error) {
	if path == "" || strings.ContainsRune(path, 0) || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", refusePath(path, "name the file by its exact absolute path, with no '..', '.', or repeated separator")
	}
	return s.withDeadline(ctx, path, func() (string, error) { return s.snapshotFile(c, path, callDir) })
}

// snapshotFile: (1) lstat: a one-link regular file the caller's uid owns;
// (2) pin it with no link followed (pinNoLinks) and fstat the pin: same
// dev/ino, same checks; (3) the kernel's path for the pin is the request;
// (4) reopen the pinned inode, copy, and refuse if size, mtime or ctime
// moved. On Linux the pin is O_PATH, so a FIFO or device swapped in after
// (1) is never opened; macOS has no O_PATH, so a swapped-in FIFO gets one
// non-blocking open (only root makes device nodes). (4) catches write(2),
// not a writer through a shared mapping it already holds: that writer owns
// the file and chose its bytes anyway, so the copy may be torn but is
// never anyone else's, and the tool reads it frozen.
func (s *snapshotter) snapshotFile(c Caller, path, callDir string) (string, error) {
	uid, err := strconv.ParseUint(c.UID, 10, 32)
	if err != nil || uid == 0 || int64(uid) == int64(s.daemonUID) {
		return "", refusePath(path, "the daemon reads files only for a calling user other than root and itself")
	}
	var lst unix.Stat_t
	if err := unix.Lstat(path, &lst); err != nil {
		return "", refusePath(path, notOwned)
	}
	if why := s.ownedRegular(&lst, uint32(uid)); why != "" {
		return "", refusePath(path, "%s", why)
	}
	s.at("looked")
	f, st, err := s.openChecked(path, uint32(uid), &lst)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	fd := int(f.Fd())
	s.at("opened")
	dst, err := s.copyOut(f, path, callDir)
	if err != nil {
		return "", err
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil || changed(&after, st) {
		_ = os.Remove(dst)
		return "", refusePath(path, "changed while it was being copied")
	}
	return dst, nil
}

// openChecked pins path with no link followed and returns it open for
// reading only if the pinned object is the one lst described, still passes
// ownedRegular, and the kernel's path for it is path itself.
func (s *snapshotter) openChecked(path string, uid uint32, lst *unix.Stat_t) (*os.File, *unix.Stat_t, error) {
	pin, err := pinNoLinks(path)
	if err != nil {
		return nil, nil, refusePath(path, "cannot be opened without following a link")
	}
	defer func() { _ = unix.Close(pin) }()
	s.at("pinned")
	var st unix.Stat_t
	if err := unix.Fstat(pin, &st); err != nil || st.Dev != lst.Dev || st.Ino != lst.Ino {
		return nil, nil, refusePath(path, "changed while it was being opened")
	}
	if why := s.ownedRegular(&st, uid); why != "" {
		return nil, nil, refusePath(path, "%s", why)
	}
	if got, err := fdPath(pin); err != nil || got != path {
		return nil, nil, refusePath(path, "is not its own real path; name the file by its real path")
	}
	fd, err := readPinned(pin)
	var rst unix.Stat_t
	if err == nil && (unix.Fstat(fd, &rst) != nil || rst.Dev != st.Dev || rst.Ino != st.Ino) {
		_ = unix.Close(fd)
		err = unix.ESTALE
	}
	if err != nil {
		return nil, nil, refusePath(path, "changed while it was being opened")
	}
	return os.NewFile(uintptr(fd), path), &st, nil
}

// ownedRegular returns why st is not a single-link regular file of at most
// the cap owned by uid, or "". A second link may be one another user made
// to this file, so it is refused too.
func (s *snapshotter) ownedRegular(st *unix.Stat_t, uid uint32) string {
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uid {
		return notOwned
	}
	if st.Nlink != 1 {
		return "has more than one link; copy it to a file of its own"
	}
	if st.Size > s.maxBytes {
		return "is larger than the daemon copies for a call"
	}
	return ""
}

// changed reports whether a file moved between two fstats.
func changed(after, before *unix.Stat_t) bool {
	return after.Size != before.Size || after.Mtim != before.Mtim || after.Ctim != before.Ctim
}

// copyOut writes f to a new 0600 file in callDir, all or nothing.
func (s *snapshotter) copyOut(f *os.File, path, callDir string) (string, error) {
	dst := filepath.Join(callDir, snapshotName(path))
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- a fresh name inside the call's private directory
	if err != nil {
		return "", refusePath(path, "cannot be copied for the call")
	}
	n, err := io.Copy(out, io.LimitReader(f, s.maxBytes+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil || n > s.maxBytes {
		_ = os.Remove(dst)
		return "", refusePath(path, "cannot be copied whole for the call")
	}
	return dst, nil
}
