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

package ebpf

import (
	"os"
	"path/filepath"
	"testing"
)

// The mount_lock address proves mount crossings (#13623), so every way the
// file can fail to name exactly one kernel data symbol must yield 0, which
// leaves those names unproven rather than read through a wrong pointer.
func TestKallsymsAddrNamesOnlyOneVisibleKernelDataSymbol(t *testing.T) {
	for _, c := range []struct {
		name, file string
		want       uint64
	}{
		{"data symbol", "ffffffff81000000 T _stext\nffffffff8a1b2c40 b mount_lock\n", 0xffffffff8a1b2c40},
		{"hidden by kptr_restrict", "0000000000000000 b mount_lock\n", 0},
		{"absent", "ffffffff81000000 T _stext\n", 0},
		{"module symbol", "ffffffffc0001000 b mount_lock\t[evil]\n", 0},
		{"a function, not data", "ffffffff81000000 T mount_lock\n", 0},
		{"ambiguous", "ffffffff8a1b2c40 b mount_lock\nffffffff8a1b2d40 d mount_lock\n", 0},
		{"prefix only", "ffffffff8a1b2c40 b mount_lock_extra\n", 0},
	} {
		p := filepath.Join(t.TempDir(), "kallsyms")
		if err := os.WriteFile(p, []byte(c.file), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := kallsymsAddr(p, "mount_lock"); got != c.want {
			t.Errorf("%s: got %#x, want %#x", c.name, got, c.want)
		}
	}
	if got := kallsymsAddr(filepath.Join(t.TempDir(), "missing"), "mount_lock"); got != 0 {
		t.Errorf("unreadable file: got %#x", got)
	}
}
