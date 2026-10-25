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

package nodeshim

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/aflock-ai/rookery/cilock/internal/launchdbox"
	"github.com/aflock-ai/rookery/cilock/internal/sbcheck"
)

// measured is the agent as the darwin shim hashed it, by path: a Mac has
// no fexecve, so the shim execs the path, and the binding stands only
// because launchdbox.TrustedExecutable holds before and after: no account
// but root or the node (owners) can change what the path names. The agent
// uid cannot swap it; root can, and neither check here stops root.
type measured struct {
	path   string
	owners []int
	id     fileID
	sum    string
	cdhash string // what csops(CS_OPS_CDHASH) must report once the kernel runs it
}

// fileID is what a rewrite, a rename over, or a replace changes.
type fileID struct {
	dev, ino     uint64
	size         int64
	mtime, ctime syscall.Timespec
}

func idOf(fi os.FileInfo) (fileID, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, false
	}
	return fileID{uint64(st.Dev), st.Ino, st.Size, st.Mtimespec, st.Ctimespec}, true // #nosec G115 -- a dev_t is not negative
}

// trustedExecutable is launchdbox.TrustedExecutable; a variable only so a
// test, which cannot make root-owned directories, can stand in for it.
var trustedExecutable = launchdbox.TrustedExecutable

// machO are the magics of a Mach-O image the darwin shim names: a 64-bit
// thin image (little-endian) and a fat header.
var machO = [][]byte{{0xcf, 0xfa, 0xed, 0xfe}, {0xca, 0xfe, 0xba, 0xbe}}

// measure refuses name unless TrustedExecutable admits it, then hashes it
// through one descriptor, refuses anything but a Mach-O image (a "#!"
// script would run an interpreter the hello never names, and the receipt
// records interpreters: []), names it by the cdhash an arm64 kernel will
// report for it (sbcheck.ImageCDHash, refusing an unsigned image), and
// checks the path still names that file.
func measure(name string, owners []int) (*measured, error) {
	if err := trustedExecutable(name, owners...); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- the spec's agent, behind TrustedExecutable just above
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	id, ok := idOf(fi)
	if !ok || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	magic := make([]byte, 4)
	if n, _ := f.ReadAt(magic, 0); n != 4 || !isMachO(magic) {
		return nil, fmt.Errorf("%s is not a Mach-O executable", name)
	}
	cdhash, err := sbcheck.ImageCDHash(f, fi.Size())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(f, 0, maxExeBytes+1))
	switch {
	case err != nil:
		return nil, err
	case n > maxExeBytes:
		return nil, fmt.Errorf("%s is over %d bytes", name, maxExeBytes)
	}
	if now, err := f.Stat(); err != nil || !sameID(now, id) {
		return nil, fmt.Errorf("%s changed while it was measured", name)
	}
	m := &measured{path: name, owners: owners, id: id, sum: hex.EncodeToString(h.Sum(nil)), cdhash: cdhash}
	return m, m.unchanged()
}

func isMachO(magic []byte) bool {
	for _, m := range machO {
		if bytes.Equal(magic, m) {
			return true
		}
	}
	return false
}

func sameID(fi os.FileInfo, want fileID) bool {
	id, ok := idOf(fi)
	return ok && id == want
}

// unchanged refuses unless the path is still trusted and still names the
// file measured.
func (m *measured) unchanged() error {
	if err := trustedExecutable(m.path, m.owners...); err != nil {
		return err
	}
	fi, err := os.Lstat(m.path)
	if err != nil || !sameID(fi, m.id) {
		return fmt.Errorf("%s changed after it was measured", m.path)
	}
	return nil
}
