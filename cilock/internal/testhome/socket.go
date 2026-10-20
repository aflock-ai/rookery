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

package testhome

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// MaxSocketPath is the longest socket path SocketPath hands out, a margin
// under sun_path: 108 bytes on Linux and 104 on darwin, the NUL included.
const MaxSocketPath = 99

// SocketPath returns a path for a unix socket the test binds, in a fresh
// short directory removed when the test ends. t.TempDir() embeds the test's
// name, and under a worker's longer TMPDIR a long test name overran sun_path
// as "bind: invalid argument" (#14214). A path over MaxSocketPath bytes fails
// the test here, naming the path, instead.
func SocketPath(t testing.TB, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatalf("socket directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	p := filepath.Join(dir, name)
	if err := checkSocketPath(p); err != nil {
		t.Fatal(err)
	}
	return p
}

func checkSocketPath(p string) error {
	if len(p) > MaxSocketPath {
		return fmt.Errorf("socket path %q is %d bytes, over the %d sun_path allows here; set a shorter TMPDIR", p, len(p), MaxSocketPath)
	}
	return nil
}
