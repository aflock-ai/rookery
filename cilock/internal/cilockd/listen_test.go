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

package cilockd

import (
	"context"
	"errors"
	"net"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestCD20_ListenRefusesEveryAddressButTheOne(t *testing.T) {
	for _, a := range []string{
		"0.0.0.0:7717", ":7717", "[::]:7717", "[::1]:7717", "localhost:7717", "127.0.0.2:7717",
		"127.0.0.1:7718", "127.0.0.1:0", "127.0.0.1", "127.0.0.1:07717", "10.0.0.1:7717", "",
		"127.0.0.1:7717 ", " 127.0.0.1:7717", "[::ffff:127.0.0.1]:7717", "127.1:7717", "2130706433:7717",
	} {
		t.Run(a, func(t *testing.T) {
			ln, err := Listen(context.Background(), a)
			if ln != nil {
				_ = ln.Close()
				t.Fatalf("bound %q", a)
			}
			var re *RefusalError
			if !errors.As(err, &re) || re.Refusal.Code != CodeListenNotLoopback || re.Refusal.Remediation.Actor != ActorOperator {
				t.Fatalf("Listen(%q) = %v, want %s", a, err, CodeListenNotLoopback)
			}
			if !strings.HasPrefix(err.Error(), "cilockd-refusal: {") {
				t.Fatalf("error is not one cilockd-refusal line: %v", err)
			}
		})
	}
	if err := ValidateListen(ListenAddr); err != nil {
		t.Fatalf("refused %s: %v", ListenAddr, err)
	}
}

// §11.2: a wildcard squatter on the port must collide on macOS as on Linux.
// With Go's default SO_REUSEADDR=1 a BSD 127.0.0.1 bind coexists with it.
func TestBindCollidesWithAWildcardSquatter(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("windows: sockopt_windows_test.go checks the squatter property in its Windows form")
	}
	squat, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = squat.Close() }()
	port := strconv.Itoa(squat.Addr().(*net.TCPAddr).Port)
	if ln, err := bind(context.Background(), "127.0.0.1:"+port); err == nil {
		_ = ln.Close()
		t.Fatal("127.0.0.1 bind coexisted with a 0.0.0.0 squatter on the same port")
	}
}
