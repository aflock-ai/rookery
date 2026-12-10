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
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

// The tests that trace a real go build care about what the build does to its
// OWN packages: the archives it writes and reads back, and the counters its
// compiler and linker keep. Compiling the standard library from an empty cache
// under ptrace adds tens of seconds and none of that evidence, so the standard
// library is built once, untraced, into a cache every such test copies. The
// module under test is new to that cache, so the traced build still compiles
// and links it.
var goStdCache struct {
	once sync.Once
	dir  string
	err  error
}

// warmedGoCache returns a private copy of a GOCACHE holding the standard
// library as goBin builds it, for a traced build of a fresh module.
func warmedGoCache(t *testing.T, goBin string) string {
	t.Helper()
	goStdCache.once.Do(func() {
		//nolint:testtempleak // shared by every test in the package; TestMain removes it through removeWarmedGoCache
		goStdCache.dir, goStdCache.err = os.MkdirTemp("", "commandrun-gocache-")
		if goStdCache.err != nil {
			return
		}
		src := filepath.Join(goStdCache.dir, "mod")
		for name, body := range map[string]string{
			"go.mod":  "module example.test/warm\n\ngo 1.21\n",
			"main.go": "package main\n\nfunc main() { println(\"warm\") }\n",
		} {
			if goStdCache.err = os.MkdirAll(src, 0o755); goStdCache.err != nil { //nolint:gosec // a test fixture
				return
			}
			if goStdCache.err = os.WriteFile(filepath.Join(src, name), []byte(body), 0o644); goStdCache.err != nil { //nolint:gosec // a test fixture
				return
			}
		}
		cmd := exec.Command(goBin, "build", "-o", filepath.Join(goStdCache.dir, "warm.bin"), ".")
		cmd.Dir = src
		cmd.Env = append(os.Environ(),
			"HOME="+filepath.Join(goStdCache.dir, "home"), "XDG_CONFIG_HOME=", "GOTELEMETRYDIR=",
			"GOCACHE="+filepath.Join(goStdCache.dir, "cache"), "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local", "GOWORK=off")
		if out, err := cmd.CombinedOutput(); err != nil {
			goStdCache.err = &warmGoCacheError{err: err, out: string(out)}
		}
	})
	if goStdCache.err != nil {
		t.Fatalf("warming the go build cache: %v", goStdCache.err)
	}
	cache := filepath.Join(t.TempDir(), "cache")
	if out, err := exec.Command("cp", "-a", filepath.Join(goStdCache.dir, "cache"), cache).CombinedOutput(); err != nil {
		t.Fatalf("copying the warmed go build cache: %v: %s", err, out)
	}
	return cache
}

type warmGoCacheError struct {
	err error
	out string
}

func (e *warmGoCacheError) Error() string { return e.err.Error() + ": " + e.out }

// removeWarmedGoCache deletes the shared warm-up directory; TestMain calls it.
func removeWarmedGoCache() {
	if goStdCache.dir != "" {
		_ = os.RemoveAll(goStdCache.dir)
	}
}
