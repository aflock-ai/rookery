// jade:ring local

// Copyright 2026 The Witness Contributors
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

package sbom

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/log"
)

type warnCapture struct {
	log.SilentLogger
	lines []string
}

func (w *warnCapture) Warnf(format string, args ...interface{}) {
	w.lines = append(w.lines, fmt.Sprintf(format, args...))
}

func (w *warnCapture) Warn(args ...interface{}) { w.lines = append(w.lines, fmt.Sprint(args...)) }

// An SBOM of no known format says what it looked like: its size and its
// top-level keys, never values (PRODLOG-30).
func TestUnknownSBOMTypeNamesItsShape(t *testing.T) {
	prev := log.GetLogger()
	w := &warnCapture{}
	log.SetLogger(w)
	t.Cleanup(func() { log.SetLogger(prev) })

	var a SBOMAttestor
	_ = a.UnmarshalJSON([]byte(`{"zeta":1,"alpha":{"secret":"x"}}`))

	if len(w.lines) != 1 {
		t.Fatalf("want one warning, got %q", w.lines)
	}
	got := w.lines[0]
	if !strings.HasPrefix(got, "Unknown sbom predicate type") || !strings.Contains(got, `top-level keys: "alpha", "zeta"`) {
		t.Fatalf("warning does not name the shape: %q", got)
	}
	if strings.Contains(got, "secret") {
		t.Fatalf("warning must not carry values: %q", got)
	}
}

func TestTopLevelKeysBounds(t *testing.T) {
	if got := topLevelKeys([]byte(`[1]`)); got != "not a JSON object" {
		t.Fatalf("got %q", got)
	}
	if got := topLevelKeys([]byte(`null`)); got != "not a JSON object" {
		t.Fatalf("null: got %q", got)
	}
	if got := topLevelKeys([]byte(`{}`)); got != "none" {
		t.Fatalf("empty: got %q", got)
	}
	if got := topLevelKeys([]byte(`{"a":1,"b":2,"c":3,"d":4,"e":5,"f":6,"g":7,"h":8,"i":9}`)); got != `"a", "b", "c", "d", "e", "f", "g", "h" and 1 more` {
		t.Fatalf("got %q", got)
	}
}

// A key is untrusted input: a newline in it is escaped, never a line break
// in the log, and a long key is cut.
func TestTopLevelKeysEscapesAndCuts(t *testing.T) {
	got := topLevelKeys([]byte(`{"line\nlevel=error msg=forged":1,"` + strings.Repeat("k", 200) + `":2}`))
	if strings.ContainsAny(got, "\n\r") {
		t.Fatalf("a control character reached the log text: %q", got)
	}
	if !strings.Contains(got, `"line\nlevel=error msg=forged"`) {
		t.Fatalf("the newline is not escaped: %q", got)
	}
	if len(got) > 2*(maxLoggedKeyLen+8)+4 {
		t.Fatalf("a long key was not cut: %d bytes", len(got))
	}
}
