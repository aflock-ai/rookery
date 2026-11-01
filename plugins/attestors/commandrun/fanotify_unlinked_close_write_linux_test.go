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
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runFanotifyTraced(t *testing.T, script string) (*CommandRun, string) {
	t.Helper()
	requireRootForIOChannel(t)
	t.Setenv(EnvVarTraceMode, "auto")
	t.Setenv(EnvVarFanotify, "1")
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(ws, 0o777); err != nil {
		t.Fatal(err)
	}
	makeChainTraversable(ws)
	rc, err := runIOChannelTraced(t, ws, []string{"/bin/sh", "-c", script})
	if err != nil {
		var fe *fanotifyUnavailableError
		if errors.As(err, &fe) {
			t.Skipf("fanotify unavailable here: %v", err)
		}
	}
	if err != nil || rc.ExitCode != 0 {
		t.Fatalf("exit %d: %v %s", rc.ExitCode, err, rc.Stderr)
	}
	return rc, ws
}

// A file the build unlinks before closing it is still close-written:
// /proc/self/fd names it "<path> (deleted)". That is no name the file has, so
// it must not come back as a product (or an unproven one) under it.
func TestFanotifyCloseWriteOfUnlinkedFileIsNoProduct(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	rc, ws := runFanotifyTraced(t, `exec 3>scratch; rm scratch; printf scratch >&3; exec 3>&-; printf built > out`)
	outputs := rc.TraceOutputs()
	if _, ok := outputs[filepath.Join(ws, "out")]; !ok {
		t.Fatalf("control: product %q missing (%d outputs)", filepath.Join(ws, "out"), len(outputs))
	}
	// Only fanotify's entries are this handler's. The ptrace tracer names a
	// write through the descriptor's link too and records the same suffix
	// (source trace-write-gone, writeTarget); that is its own bug, logged.
	for p, e := range outputs {
		if !strings.HasSuffix(p, " (deleted)") {
			continue
		}
		if strings.HasPrefix(e.Source, "fanotify-") {
			t.Errorf("product %q (source %s) is a readlink suffix, not a file", p, e.Source)
		} else {
			t.Logf("known, not fanotify's: product %q (source %s) is a readlink suffix", p, e.Source)
		}
	}
	for _, p := range rc.productsUnproven {
		if strings.HasSuffix(p, " (deleted)") {
			t.Errorf("unproven product %q is a readlink suffix, not a file", p)
		}
	}
}
