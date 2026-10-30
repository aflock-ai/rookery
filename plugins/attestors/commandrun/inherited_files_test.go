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

package commandrun

import (
	"fmt"
	"strings"
	"testing"
)

// #15638: a file the build reads or writes through a descriptor it inherited
// from before the trace (`exec 3<input`, a make jobserver, a CI runner's
// pre-opened file) leaves no open for any tracer or for fanotify, so it was
// silently neither a material nor a product. Every regular file the build
// inherits is now a counted gap that names it.
func TestDeriveTraceCoverage_InheritedFilesAreANamedCountedGap(t *testing.T) {
	files := []string{"/ws/input.bin (fd 3, read)", "/ext/output.bin (fd 5, write)"}
	for _, backend := range []string{TraceBackendEBPF, TraceBackendPtrace} {
		t.Run(backend, func(t *testing.T) {
			c := deriveTraceCoverage(traceCoverageInput{
				Backend:     backend,
				Fanotify:    fanotifyOutcome{State: fanotifyActive},
				Diagnostics: TraceDiagnostics{EBPFSendHookAttached: true, OpenWitnessAttached: true, InheritedFiles: files},
			})
			g, ok := gapKinds(c)[GapFilesInherited]
			if !ok || c.Complete {
				t.Fatalf("coverage %+v: want gap %q and complete=false", c, GapFilesInherited)
			}
			if g.Count != 2 {
				t.Errorf("gap count = %d, want 2", g.Count)
			}
			for _, f := range files {
				if !strings.Contains(g.Detail, f) {
					t.Errorf("gap detail %q does not name %q", g.Detail, f)
				}
			}
		})
	}
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{EBPFSendHookAttached: true, OpenWitnessAttached: true},
	})
	if _, ok := gapKinds(c)[GapFilesInherited]; ok {
		t.Fatalf("a build that inherited no file reports %s: %+v", GapFilesInherited, c.Gaps)
	}
}

// The detail names a bounded number of files; the count is always exact.
func TestDeriveTraceCoverage_InheritedFilesDetailIsBounded(t *testing.T) {
	files := make([]string, 0, 100)
	for i := range 100 {
		files = append(files, fmt.Sprintf("/ws/f%03d (fd %d, read)", i, i+3))
	}
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{EBPFSendHookAttached: true, OpenWitnessAttached: true, InheritedFiles: files},
	})
	g := gapKinds(c)[GapFilesInherited]
	if g.Count != 100 {
		t.Fatalf("count = %d, want 100", g.Count)
	}
	if !strings.Contains(g.Detail, files[0]) || strings.Contains(g.Detail, files[99]) || !strings.Contains(g.Detail, "84 more") {
		t.Fatalf("detail is not the first 16 names plus a remainder: %q", g.Detail)
	}
}
