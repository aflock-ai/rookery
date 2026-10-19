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

// Package nodeshim is `cilock node shim`, the first process inside
// cilock-agent@<user>.service (plan docs/design/planned/alps2-linux-v5.md,
// sections 3.3 and 5.3). It generates the session key, measures the agent
// through the descriptor it will exec, reports both to the node, and execs
// that descriptor only after the node answers go. Every file it touches
// before exec goes through safefs; lint_test.go holds it to that.
package nodeshim

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/safefs"
	"golang.org/x/sys/unix"
)

const maxExeBytes = 1 << 31

// measured is a file as the shim hashed it, held open by descriptor.
type measured struct {
	path string
	f    *os.File
	id   safefs.Identity
	sum  string
}

// measure opens an ELF agent through safefs, refuses it unless only root or
// uid could have written it, and hashes it through the descriptor. A change
// to the inode while it was read is refused.
func measure(name string, uid uint32) (*measured, error) {
	f, err := safefs.OpenExecutable(name)
	if err != nil {
		return nil, err
	}
	m := &measured{path: name, f: f}
	if err = safefs.CheckOwned(f, uid); err == nil {
		m.id, err = safefs.Stat(f)
	}
	if err == nil {
		h := sha256.New()
		var n int64
		n, err = io.Copy(h, io.NewSectionReader(f, 0, maxExeBytes+1))
		switch {
		case err != nil:
		case n > maxExeBytes:
			err = fmt.Errorf("%s is over %d bytes", name, maxExeBytes)
		case !isELF(f):
			err = fmt.Errorf("%s is not an ELF executable", name)
		default:
			m.sum = hex.EncodeToString(h.Sum(nil))
			err = m.unchanged()
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return m, nil
}

func isELF(f *os.File) bool {
	magic := make([]byte, 4)
	n, _ := f.ReadAt(magic, 0)
	return n == 4 && string(magic) == "\x7fELF"
}

// unchanged refuses when the inode moved since it was measured, or its path
// now names another file. ctime catches a rewrite or a rename aside and back.
func (m *measured) unchanged() error {
	now, err := safefs.Stat(m.f)
	if err != nil || now != m.id {
		return fmt.Errorf("%s changed after it was measured", m.path)
	}
	g, err := safefs.OpenExecutable(m.path)
	if err != nil {
		return fmt.Errorf("%s: %w", m.path, err)
	}
	defer func() { _ = g.Close() }()
	if again, err := safefs.Stat(g); err != nil || again != m.id {
		return fmt.Errorf("%s now names a file other than the one measured", m.path)
	}
	return nil
}

// sumSelf hashes cilock's own image through /proc/self/exe, a link the
// kernel keeps to the running binary.
func sumSelf(name string) (string, error) {
	fd, err := unix.Open(name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("own image: %w", err)
	}
	f := os.NewFile(uintptr(fd), name) // #nosec G115 -- a descriptor fits a uintptr
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("own image: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// EnvNamesDigest is SHA-256 over the sorted variable names, one per line.
func EnvNamesDigest(env []string) string {
	names := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		names = append(names, name)
	}
	sort.Strings(names)
	sum := sha256.Sum256([]byte(strings.Join(names, "\n")))
	return hex.EncodeToString(sum[:])
}

func without(env []string, name string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if !strings.HasPrefix(kv, name+"=") {
			out = append(out, kv)
		}
	}
	return out
}
