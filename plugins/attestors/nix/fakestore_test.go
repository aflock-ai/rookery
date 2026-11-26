// jade:ring local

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
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// fakeStore is a store directory under a temp dir plus the answers a fake
// nix-store gives about it. Store objects are real files so they are hashed
// for real; only the database's claims are scripted.
type fakeStore struct {
	t     *testing.T
	dir   string // the store directory
	n     int
	reqs  map[string][]string // root -> requisites
	hash  map[string]string   // path -> what the database says (a spelling nix-store prints)
	fail  map[string]error    // path -> error from Hashes when asked
	reqEr error
	// dropRoot makes Requisites leave the root out of its answer; emptyAnswer makes it answer with nothing.
	dropRoot, emptyAnswer bool
	// requisiteCalls counts the closure queries made.
	requisiteCalls int
}

func newFakeStore(t *testing.T) *fakeStore {
	// The store directory is the real path: on macOS t.TempDir is under /var, a link to /private/var, and a
	// profile that resolves into the store resolves through it.
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	return &fakeStore{t: t, dir: filepath.Join(base, "store"), reqs: map[string][]string{}, hash: map[string]string{}, fail: map[string]error{}}
}

// obj creates a store object (a file with the given content) and returns its path.
func (f *fakeStore) obj(name, content string) string {
	f.t.Helper()
	require.NoError(f.t, os.MkdirAll(f.dir, 0o755))
	f.n++
	p := filepath.Join(f.dir, fmt.Sprintf("%032d-%s", f.n, name))
	require.NoError(f.t, os.WriteFile(p, []byte(content), 0o644))
	return p
}

// claimTruth makes the database claim the true narHash of p.
func (f *fakeStore) claimTruth(p string) string {
	f.t.Helper()
	h, _, err := narHash(p, narOptions{})
	require.NoError(f.t, err)
	f.hash[p] = "sha256:" + encodeNix32(h)
	return hex.EncodeToString(h)
}

func (f *fakeStore) Version(context.Context) (string, error) {
	return "nix-store (Nix) 2.18.1\nsecond line", nil
}

func (f *fakeStore) Requisites(_ context.Context, root string) ([]string, error) {
	f.requisiteCalls++
	if f.reqEr != nil {
		return nil, f.reqEr
	}
	r, ok := f.reqs[root]
	if !ok {
		return nil, fmt.Errorf("path %s is not valid", root)
	}
	if f.emptyAnswer {
		return nil, nil
	}
	if f.dropRoot {
		return r, nil
	}
	return append([]string{root}, r...), nil
}

func (f *fakeStore) Hashes(_ context.Context, paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		if err := f.fail[p]; err != nil {
			return nil, err
		}
		h, ok := f.hash[p]
		if !ok {
			return nil, fmt.Errorf("path %s is not valid", p)
		}
		out = append(out, h)
	}
	return out, nil
}

// withStore makes an attestor that reads the fake store with a profile flag
// pointing at a profile link in a temp dir. env supplies the environment.
func withStore(f *fakeStore, env map[string]string) *Attestor {
	a := New()
	a.storeDir = f.dir
	a.tool = f
	a.getenv = quietEnv(f.t, env)
	a.confDir = f.t.TempDir()
	a.workers = 3
	return a
}

// profileLink makes <dir>/<name> -> target, the profile a step names.
func profileLink(t *testing.T, dir, name, target string) string {
	t.Helper()
	l := filepath.Join(dir, name)
	require.NoError(t, os.Symlink(target, l))
	return l
}
