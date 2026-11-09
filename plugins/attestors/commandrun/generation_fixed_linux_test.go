// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package commandrun

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Only xfs and tmpfs generations tie a digest to a read: ext2/3/4 (one magic)
// let the owner set i_generation, and anything unlisted is refused too.
func TestGenerationFixedTrustsOnlyFilesystemsThatCannotSetIt(t *testing.T) {
	const ext4, btrfs, overlay = 0xEF53, 0x9123683E, 0x794C7630
	for _, c := range []struct {
		name  string
		magic uint64
		want  bool
	}{
		{"xfs", xfsSuperMagic, true},
		{"tmpfs", tmpfsSuperMagic, true},
		{"ext2/3/4", ext4, false},
		{"btrfs (not listed)", btrfs, false},
		{"overlayfs (not listed)", overlay, false},
		{"unknown", 0, false},
	} {
		if got := generationFixed(c.magic); got != c.want {
			t.Errorf("%s: generationFixed(%#x) = %v, want %v", c.name, c.magic, got, c.want)
		}
	}
}

// fdGeneration reads no generation on a filesystem generationFixed refuses,
// however readable the ioctl is there.
func TestFdGenerationGivesNoneWhereTheOwnerCanSetIt(t *testing.T) {
	dir := t.TempDir()
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p) //nolint:gosec // the test's own file
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // read-only
	var fst unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &fst); err != nil { //nolint:gosec // a descriptor fits an int
		t.Fatal(err)
	}
	_, ok := fdGeneration(int(f.Fd()), fst.Ino)                  //nolint:gosec // as above
	if fixed := generationFixed(uint64(st.Type)); !fixed && ok { //nolint:gosec,unconvert // Type's width and sign differ across GOARCH
		t.Fatalf("filesystem %#x lets the owner set the generation, yet fdGeneration gave one", st.Type)
	}
}
