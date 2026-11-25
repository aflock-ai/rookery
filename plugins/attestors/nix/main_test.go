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
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestMain lets the test binary stand in for Nix's multicall binary: Nix
// installs one program, `nix`, and links nix-store to it, and it decides what
// to be from the name it was started under (argv[0]). Started as nix-store it
// answers the three queries the attestor makes; started under any other name
// it refuses them, as `nix` does.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "--") && os.Getenv("NIX_ATTEST_FAKE") != "off" {
		if filepath.Base(os.Args[0]) != "nix-store" {
			fmt.Fprintf(os.Stderr, "error: unrecognised flag '%s' (started as %s)\n", os.Args[1], filepath.Base(os.Args[0]))
			os.Exit(1)
		}
		switch strings.Join(os.Args[1:min(len(os.Args), 3)], " ") {
		case "--version":
			environ := os.Environ()
			keys := make([]string, 0, len(environ))
			for _, kv := range environ {
				k, _, _ := strings.Cut(kv, "=")
				keys = append(keys, k)
			}
			sort.Strings(keys)
			fmt.Printf("nix-store (Nix) 2.99 env=%s\n", strings.Join(keys, ","))
		case "--query --requisites":
			fmt.Println(os.Args[3])
		case "--query --hash":
			for range os.Args[3 : len(os.Args)-len(storeArgs)] {
				fmt.Println("sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73")
			}
		default:
			fmt.Fprintln(os.Stderr, "unexpected", os.Args[1:])
			os.Exit(2)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
