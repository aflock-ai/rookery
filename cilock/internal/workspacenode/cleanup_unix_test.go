// jade:ring local

//go:build unix

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package workspacenode

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// readOnlyCache writes a cache shaped as go leaves one: modules directories
// of files, each with a nested directory, every directory 0555 and file
// 0444. It returns how many files it wrote.
func readOnlyCache(t *testing.T, root string, modules int) int {
	t.Helper()
	files := 0
	for i := range modules {
		mod := filepath.Join(root, "example.com", fmt.Sprintf("m%d@v1.0.0", i))
		if err := os.MkdirAll(filepath.Join(mod, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"go.mod", "a.go", "sub/b.go"} {
			if err := os.WriteFile(filepath.Join(mod, f), []byte("x"), 0o444); err != nil { // #nosec G306 -- a test fixture
				t.Fatal(err)
			}
			files++
		}
	}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = os.Chmod(p, 0o555) // #nosec G302 -- as go leaves a module tree
		}
		return nil
	})
	t.Cleanup(func() {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o700) // #nosec G302 -- test cleanup
			}
			return nil
		})
	})
	return files
}

func countFiles(root string) int {
	n := 0
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			n++
		}
		return nil
	})
	return n
}

// stopped is the panic the test's chmod raises to stop a removal part-way,
// as cleanWait's deadline stops the fill unit.
type stopped struct{}

// A removal stopped part-way has already removed what it finished: the next
// pass starts from less, never from the same whole tree. Stopped at every
// point from its second directory on, it has removed something.
func TestRemoveTreeMakesProgressBeforeItIsStopped(t *testing.T) {
	const modules = 6
	// Directories in the cache: root, example.com, and per module the module
	// and its sub.
	dirs := 2 + 2*modules
	for stopAt := 4; stopAt <= dirs; stopAt++ {
		t.Run(fmt.Sprintf("stopped at chmod %d", stopAt), func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "cache")
			total := readOnlyCache(t, root, modules)
			old := chmod
			t.Cleanup(func() { chmod = old })
			calls := 0
			chmod = func(p string, m fs.FileMode) error {
				if calls++; calls == stopAt {
					panic(stopped{})
				}
				return old(p, m)
			}
			caught := func() (caught bool) {
				defer func() {
					r := recover()
					if r != nil && r != (stopped{}) {
						panic(r)
					}
					caught = r != nil
				}()
				_ = removeTree(root)
				return false
			}()
			// The stop fired part-way: had it never fired, a whole removal
			// would pass the progress check below without testing it.
			if !caught {
				t.Fatalf("the removal was never stopped at chmod %d (%d calls)", stopAt, calls)
			}
			left := countFiles(root)
			if left == 0 || left >= total {
				t.Fatalf("stopped at chmod %d of %d, %d of %d files left: want some removed and some left", stopAt, dirs, left, total)
			}
			// The next pass finishes from what is left.
			chmod = old
			if err := removeTree(root); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(root); !os.IsNotExist(err) {
				t.Fatalf("the next pass left the cache: %v", err)
			}
		})
	}
}

// A whole removal leaves nothing of a read-only cache, and never follows a
// link out of it: a linked directory outside keeps its entries and mode.
func TestRemoveTreeRemovesAReadOnlyCacheAndNoLinkTarget(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "keep"), []byte("x"), 0o444); err != nil { // #nosec G306 -- a test fixture
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o555); err != nil { // #nosec G302 -- a test fixture
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(outside, 0o700) }) // #nosec G302 -- test cleanup
	root := filepath.Join(base, "cache")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	readOnlyCache(t, root, 3)
	if err := removeTree(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatalf("the cache is still there: %v", err)
	}
	fi, err := os.Stat(outside)
	if err != nil || fi.Mode().Perm() != 0o555 {
		t.Fatalf("the link's target was changed: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Fatalf("the link's target lost its entry: %v", err)
	}
	if err := removeTree(root); err != nil {
		t.Fatalf("removing an absent tree: %v", err)
	}
}
