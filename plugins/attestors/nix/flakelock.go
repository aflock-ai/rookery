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

package nix

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const maxFlakeLockBytes = 16 << 20

// FlakeLock is the commit's flake.lock as the bytes that were read: where it was found, the digest of
// exactly those bytes, and how many there were. The attestor does not parse the lock. What a lock says about
// its inputs is a claim about the bytes, and a policy that wants it recomputes it from the file, which the
// digest and the commit pin; parsing an untrusted file into signed per-input claims is a surface of its own.
type FlakeLock struct {
	// Path is as the attestor was told to find it, relative to the working directory when it is under it.
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	// Size is the number of bytes the digest covers.
	Size int64 `json:"size"`
}

// readFlakeLock reads the file at path once, through one opened handle, and digests what it read. When within
// is not empty the file is the checkout's own, and is opened inside that directory: a path that leaves it is
// refused. A link at the file's own name is refused wherever the file is, and only a regular file is read.
func readFlakeLock(path, shown, within string) (*FlakeLock, error) {
	f, err := openLockFile(path, within)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", shown)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFlakeLockBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFlakeLockBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", shown, maxFlakeLockBytes)
	}
	sum := sha256.Sum256(b)
	return &FlakeLock{Path: shown, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))}, nil
}

// openLockFile opens the lock without following a link at its name and without waiting on a FIFO swapped in
// for it. Inside the checkout every directory of the path is resolved by the checkout's own root, which
// refuses a link that leads out of it.
func openLockFile(path, within string) (*os.File, error) {
	const flags = os.O_RDONLY | openNoFollow | openNonBlock
	if within == "" {
		return os.OpenFile(path, flags, 0) //nolint:gosec // G304: the flake.lock the operator named, outside the checkout
	}
	root, err := os.OpenRoot(within)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	rel, err := filepath.Rel(within, path)
	if err != nil {
		return nil, err
	}
	// The root follows a link whose target stays inside it, whatever flags are given, so the name is judged
	// first and the handle is judged against that answer: a swap between the two is caught by SameFile.
	li, err := root.Lstat(rel)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, err
		}
		return nil, fmt.Errorf("%s is not a file of the checkout: %w", rel, err)
	}
	if li.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s is a link, which is not read", rel)
	}
	f, err := root.OpenFile(rel, flags, 0)
	if err != nil {
		return nil, fmt.Errorf("%s is not a file of the checkout: %w", rel, err)
	}
	if fi, err := f.Stat(); err != nil || !os.SameFile(li, fi) {
		_ = f.Close()
		return nil, fmt.Errorf("%s changed while it was being opened", rel)
	}
	return f, nil
}
