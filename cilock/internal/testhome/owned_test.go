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

// jade:ring local

package testhome

import (
	"os"
	"syscall"
	"testing"
)

// OwnedDir's mode must not follow the umask. Under Ubuntu's 0002 a plain
// t.TempDir() is 0775, and every owner-only check refuses it (#24722).
func TestOwnedDirIsOwnerOnlyUnderAnyUmask(t *testing.T) {
	for _, mask := range []int{0o002, 0o022, 0o000, 0o077} {
		dir := func() string {
			old := syscall.Umask(mask)
			defer syscall.Umask(old) // restored even when OwnedDir fails the test
			return OwnedDir(t)
		}()
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != 0o700 {
			t.Errorf("umask %04o: OwnedDir mode %04o, want 0700", mask, got)
		}
	}
}
