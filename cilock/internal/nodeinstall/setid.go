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

//go:build linux

package nodeinstall

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/aflock-ai/rookery/cilock/internal/nodereadback"
	"golang.org/x/sys/unix"
)

// maxSetIDReport bounds the paths agentSetIDCheck names; one is enough to fail.
const maxSetIDReport = 5

// agentSetIDCheck fails when an enabled agent's account owns a set-user-ID
// file (exec runs as the account) or a file-capability file (exec gains its
// capabilities) on a mount that honours them (#15269). A launch cannot create
// one (RestrictSUIDSGID, an empty bounding set); one from before the account
// was dedicated is caught only here. A finding wins over anything unread; a
// scan that read only part of the tree, or an account it could not resolve,
// warns and never passes.
func agentSetIDCheck(h Host) Check {
	const name = "agent-setid-files"
	agents, err := h.enabledAgents()
	if err != nil {
		return Check{name, statusWarn, "could not list enabled agents: " + err.Error()}
	}
	if len(agents) == 0 {
		return Check{name, statusPass, "no agent is enabled"}
	}
	owners := make(map[uint32]bool, len(agents))
	var unresolved []string
	for _, a := range agents {
		u, err := h.LookupUser(a.name)
		var uid uint64
		if err == nil {
			uid, err = strconv.ParseUint(u.Uid, 10, 32)
		}
		if err != nil {
			unresolved = append(unresolved, fmt.Sprintf("%s (%v)", a.name, err))
			continue
		}
		owners[uint32(uid)] = true
	}
	s := setIDScan{root: h.path("/"), owners: owners, limit: maxSetIDReport}
	s.scan()
	if len(s.found) > 0 {
		for i, f := range s.found {
			s.found[i] = strings.TrimPrefix(f, strings.TrimSuffix(h.Root, "/"))
		}
		return Check{name, statusFail, "an agent account owns files on a suid mount with the set-user-ID bit or file capabilities, which can let a process act as that account or with those capabilities outside any launch; remove the bit, the capability or the file: " + strings.Join(s.found, ", ")}
	}
	if len(unresolved) > 0 {
		return Check{name, statusWarn, "could not resolve agent accounts, so their files were not scanned: " + strings.Join(unresolved, ", ")}
	}
	if s.unread > 0 {
		return Check{name, statusWarn, fmt.Sprintf("%d paths could not be read, so the scan for agent-owned set-user-ID files is incomplete; rerun as root", s.unread)}
	}
	return Check{name, statusPass, "no agent account owns a set-user-ID or file-capability file on a suid mount"}
}

// setIDScan walks a tree for files an owner holds that are set-user-ID or
// carry security.capability. Every directory is walked whatever its mount's
// flags, and each candidate file's own mount decides (statfs on the file), so
// a suid mount beneath a nosuid one, or a single file bound over it, is seen.
// A kernel pseudo-filesystem (/proc, /sys) is not walked, and the mounts
// beneath it are walked from their own mount points, read from mountinfo.
type setIDScan struct {
	root   string
	owners map[uint32]bool
	limit  int
	found  []string
	unread int
	pseudo []string
}

func (s *setIDScan) scan() {
	seen := map[string]bool{}
	s.walk(s.root, seen)
	if len(s.pseudo) == 0 || len(s.found) >= s.limit {
		return
	}
	points, err := mountPoints(s.root)
	if err != nil {
		s.unread++
		return
	}
	for _, mp := range points {
		for _, p := range s.pseudo {
			if strings.HasPrefix(mp, p+"/") && !seen[mp] && len(s.found) < s.limit {
				s.walk(mp, seen)
			}
		}
	}
}

func (s *setIDScan) walk(top string, seen map[string]bool) {
	_ = filepath.WalkDir(top, func(p string, d fs.DirEntry, walkErr error) error {
		switch {
		case walkErr != nil:
			s.unread++
			if d != nil && d.IsDir() && p != top {
				return fs.SkipDir
			}
			return nil
		case d.IsDir():
			return s.dir(p, seen)
		case d.Type().IsRegular() && s.file(p, d):
			return fs.SkipAll
		}
		return nil
	})
}

// dir decides whether the walk enters p: not twice, not into /proc or /sys
// (recorded for the mountinfo pass), not when its mount cannot be read.
func (s *setIDScan) dir(p string, seen map[string]bool) error {
	if seen[p] {
		return fs.SkipDir
	}
	seen[p] = true
	pseudo, _, statErr := mountKind(p)
	if statErr != nil {
		s.unread++
		return fs.SkipDir
	}
	if pseudo {
		s.pseudo = append(s.pseudo, p)
		return fs.SkipDir
	}
	return nil
}

// file records p when an owner holds it, it is set-user-ID or carries file
// capabilities, and its own mount honours them. It reports whether the limit
// is reached. Anything it cannot read is counted unread.
func (s *setIDScan) file(p string, d fs.DirEntry) bool {
	info, infoErr := d.Info()
	var st *syscall.Stat_t
	if infoErr == nil {
		st, _ = info.Sys().(*syscall.Stat_t)
	}
	if st == nil {
		s.unread++
		return false
	}
	if !s.owners[st.Uid] {
		return false
	}
	why := "set-user-ID"
	if info.Mode()&os.ModeSetuid == 0 {
		caps, capErr := hasFileCaps(p)
		if capErr != nil || !caps {
			if capErr != nil {
				s.unread++
			}
			return false
		}
		why = "file capabilities"
	}
	// The file's own mount: a bind mount shares its device with what it
	// binds and can differ from its directory in nosuid.
	_, nosuid, statErr := mountKind(p)
	if statErr != nil {
		s.unread++
		return false
	}
	if nosuid {
		return false
	}
	s.found = append(s.found, p+" ("+why+")")
	return len(s.found) >= s.limit
}

// mountKind reports whether the mount holding p (a directory or a file) is a
// kernel pseudo-filesystem and whether it is nosuid. A test replaces it.
var mountKind = func(p string) (pseudo, nosuid bool, err error) {
	var sf unix.Statfs_t
	if err := unix.Statfs(p, &sf); err != nil {
		return false, false, err
	}
	switch sf.Type {
	case unix.PROC_SUPER_MAGIC, unix.SYSFS_MAGIC:
		return true, true, nil
	}
	return false, sf.Flags&unix.ST_NOSUID != 0, nil
}

// mountPoints lists every mount point under root, from root's
// /proc/self/mountinfo. A test replaces it.
var mountPoints = func(root string) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(root, "proc/self/mountinfo")) // #nosec G304 -- fixed path under the host root
	if err != nil {
		return nil, err
	}
	ms, err := nodereadback.ParseMountinfo(b)
	if err != nil {
		return nil, err
	}
	points := make([]string, 0, len(ms))
	for _, m := range ms {
		points = append(points, filepath.Join(root, m.Point))
	}
	return points, nil
}

// hasFileCaps reports whether p carries security.capability; an error other
// than "no such attribute" is returned, never read as no. A test replaces it
// (setting one needs CAP_SETFCAP).
var hasFileCaps = func(p string) (bool, error) {
	_, err := unix.Lgetxattr(p, "security.capability", nil)
	switch {
	case err == nil || errors.Is(err, unix.ERANGE):
		return true, nil
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
		return false, nil
	}
	return false, err
}
