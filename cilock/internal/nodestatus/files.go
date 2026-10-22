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

package nodestatus

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// maxFileBytes bounds what status reads of one installed file; the template
// and the polkit rule are a few KiB.
const maxFileBytes = 1 << 20

// keyType is the evidence key naming what is at a path when it is not the
// kind of file expected there.
const keyType = "type"

// Reader reads the host. Root prefixes every path so tests can use a temp
// dir; the evidence always names the host path, the one a user can ls.
// RootUID is the owner an installed file must have (0 on a host). Dial and
// Lstat are nil on a host and replaced only by tests.
type Reader struct {
	Root    string
	RootUID int
	Dial    func(path string) error
	Lstat   func(path string) (os.FileInfo, error)
}

func (r Reader) path(p string) string { return filepath.Join(r.Root, p) }

// FileSpec is one root-owned file the node depends on: the bytes this cilock
// installs there and, for the template, which digests a verifier credits.
type FileSpec struct {
	ID, Path  string
	Want      []byte
	Published func(sha256 string) string // the published name, or ""; nil when not applicable
	Check     string
}

// File reads spec.Path once, through one descriptor opened without following
// a symlink, and judges the bytes and the inode it read: unsafe when it is
// not a plain root-owned file that only root can write, else matches or
// differs against spec.Want.
func (r Reader) File(spec FileSpec) Fact {
	ev := []Item{{"path", spec.Path}}
	fail := func(err error) Fact { return withCheck(unknown(spec.ID, err, ev...), spec.Check) }
	// O_NONBLOCK: a FIFO planted at the path must not hang status.
	f, err := os.OpenFile(r.path(spec.Path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- fixed install paths
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return withCheck(describe(spec.ID, StateAbsent, ev), spec.Check)
	case errors.Is(err, syscall.ELOOP):
		return withCheck(describe(spec.ID, StateUnsafe, append(ev, Item{keyType, "symlink (not followed)"})), spec.Check)
	case err != nil:
		return fail(err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if !fi.Mode().IsRegular() {
		return withCheck(describe(spec.ID, StateUnsafe, append(ev, Item{keyType, fi.Mode().Type().String()})), spec.Check)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return fail(err)
	}
	if len(b) > maxFileBytes {
		return fail(fmt.Errorf("%s is larger than %d bytes", spec.Path, maxFileBytes))
	}
	sum := sha256Hex(b)
	ev = append(ev, Item{keySHA256, sum})
	if spec.Published != nil {
		name := spec.Published(sum)
		if name == "" {
			name = "no"
		}
		ev = append(ev, Item{"published", name})
	}
	uid, own := owner(fi)
	ev = append(ev, own...)
	ev = append(ev, Item{"mode", fmt.Sprintf("%04o", fi.Mode().Perm())})
	same := bytes.Equal(b, spec.Want)
	ev = append(ev, Item{"content", map[bool]string{true: "as this cilock installs it", false: "not what this cilock installs"}[same]})
	state := StateDiffers
	switch {
	case uid != r.RootUID || fi.Mode().Perm()&0o022 != 0:
		state = StateUnsafe
	case same:
		state = StateMatches
	}
	return withCheck(describe(spec.ID, state, ev), spec.Check)
}

// owner returns the file's uid and its owner items, or (-1, nil) when the
// file info carries no owner. A name is shown only when the lookup succeeds.
func owner(fi os.FileInfo) (int, []Item) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return -1, nil
	}
	return int(st.Uid), []Item{{"owner", name(strconv.FormatUint(uint64(st.Uid), 10), user.LookupId, func(u *user.User) string { return u.Username }) +
		":" + name(strconv.FormatUint(uint64(st.Gid), 10), user.LookupGroupId, func(g *user.Group) string { return g.Name })}}
}

func name[T any](id string, lookup func(string) (T, error), n func(T) string) string {
	if v, err := lookup(id); err == nil {
		return n(v) + "(" + id + ")"
	}
	return id
}

func withCheck(f Fact, check string) Fact {
	f.Check = check
	return f
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
