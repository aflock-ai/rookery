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

// jade:ring local

package testhome

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A test whose name alone is longer than sun_path still gets a socket path it
// can bind: the path does not carry the test's name.
func TestSocketPathBindsWhateverTheTestIsCalled(t *testing.T) {
	long := strings.Repeat("a_test_name_long_enough_to_overrun_sun_path_", 4)
	t.Run(long, func(t *testing.T) {
		p := SocketPath(t, "ctl.sock")
		if len(p) > MaxSocketPath {
			t.Fatalf("socket path %q is %d bytes", p, len(p))
		}
		if strings.Contains(p, "a_test_name") {
			t.Fatalf("socket path %q carries the test's name", p)
		}
		ln, err := net.Listen("unix", p)
		if err != nil {
			t.Fatalf("bind %q: %v", p, err)
		}
		_ = ln.Close()
	})
}

// The directory goes with the test.
func TestSocketPathIsRemovedWithTheTest(t *testing.T) {
	var dir string
	t.Run("inner", func(t *testing.T) { dir = filepath.Dir(SocketPath(t, "s")) })
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("socket directory %q outlived its test: %v", dir, err)
	}
}

// The guard names a path sun_path cannot hold before bind turns it into
// "invalid argument".
func TestCheckSocketPathRefusesWhatSunPathCannotHold(t *testing.T) {
	if err := checkSocketPath("/" + strings.Repeat("a", MaxSocketPath-1)); err != nil {
		t.Fatalf("a %d-byte path: %v", MaxSocketPath, err)
	}
	err := checkSocketPath("/" + strings.Repeat("a", MaxSocketPath))
	if err == nil || !strings.Contains(err.Error(), "TMPDIR") {
		t.Fatalf("a %d-byte path: %v", MaxSocketPath+1, err)
	}
}
