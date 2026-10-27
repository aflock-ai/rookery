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
	"slices"
	"testing"
	"time"
)

// #15832: under ptrace, an output written by writev, pwritev, pwritev2 or a
// store through a shared mapping was intermittently filed as no product, with
// no gap (TestIOChannelMatrix ptrace legs in the tracer forge, under load).
// The file's times come from the coarse clock, which lags the fine start by a
// tick, more on a busy VM. A write the trace counted (the vectored calls) is
// judged against the coarse start; a store through a mapping is no syscall, so
// nothing counted it and it was judged against the fine start, and a file
// stamped in the lag window was dropped as pre-existing.
//
// The lag is set exactly, as in the rename-over test: the coarse start a tick
// behind the fine one and the output's mtime half a millisecond before the
// fine start. No kernel timing is involved.
func TestPtraceVectoredAndMappedOutputsSurviveTheLagWindow(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	bin := compileC(t, t.TempDir(), "chanio", chanioSource(t))
	for _, c := range []struct {
		channel string
		// mapped: the bytes arrive by stores through a shared mapping,
		// which the trace cannot count, so the product must be named
		// unproven rather than passed off as a write the trace saw.
		mapped bool
	}{
		{channel: "readv-writev"},
		{channel: "pwritev"},
		{channel: "pwritev2"},
		{channel: "mmap-shared-write", mapped: true},  // msync, then munmap
		{channel: "mmap-shared-munmap", mapped: true}, // munmap, no msync
		{channel: "mmap-shared-close", mapped: true},  // close after the stores, unmapped at exit
	} {
		t.Run(c.channel, func(t *testing.T) {
			root := t.TempDir()
			ws := filepath.Join(root, "ws")
			ext := filepath.Join(root, "ext")
			for _, d := range []string{ws, ext} {
				if err := os.MkdirAll(d, 0o777); err != nil {
					t.Fatal(err)
				}
			}
			in := filepath.Join(ws, "input.bin")
			out := filepath.Join(ws, "output.bin")
			outx := filepath.Join(ext, "output.bin")
			content := ioChannelContent("ptrace-lag", c.channel)
			if err := os.WriteFile(in, content, 0o644); err != nil {
				t.Fatal(err)
			}
			makeTraceeWorkspaceAccessible(bin)
			makeChainTraversable(ws)
			makeChainTraversable(ext)

			rc := runPtraceOnly(t, ws, []string{bin, c.channel, in, out, outx})
			if rc.ExitCode == 77 {
				t.Skipf("channel unsupported here: %s", firstLine(rc.Stderr))
			}
			if rc.ExitCode != 0 {
				t.Fatalf("chanio %s exited %d: %s", c.channel, rc.ExitCode, rc.Stderr)
			}

			// The coarse clock stamped both outputs a moment before the fine
			// start, as a lagging coarse clock does on a busy VM.
			start := rc.traceStartTime
			if lag := start.Add(-lagTick); rc.traceStartCoarse.IsZero() || lag.Before(rc.traceStartCoarse) {
				rc.traceStartCoarse = lag
			}
			inWindow := start.Add(-500 * time.Microsecond)
			for _, p := range []string{out, outx} {
				if err := os.Chtimes(p, inWindow, inWindow); err != nil {
					t.Fatal(err)
				}
			}

			want := ioSHA256(content)
			if e, ok := rc.TraceInputs()[in]; !ok || e.Digest["sha256"] != want {
				t.Errorf("the input %s is not a material with its digest: %+v (present %v)", in, e, ok)
			}
			outputs := rc.TraceOutputs()
			for _, p := range []string{out, outx} {
				e, ok := outputs[p]
				if !ok {
					t.Errorf("%s, written by %s, was dropped in the lag window with no gap: products %v",
						p, c.channel, keysUnder(outputs, root))
					continue
				}
				if e.Digest["sha256"] != want {
					t.Errorf("%s is a product with digest %v (%s), file %s", p, e.Digest, e.Source, want)
				}
				if c.mapped && !slices.Contains(rc.productsUnproven, p) {
					t.Errorf("%s was written only through a mapping, which the trace cannot count, yet it is not named unproven: %v",
						p, rc.productsUnproven)
				}
			}
		})
	}
}
