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

// An SBOM of no known format says what it looked like: its size, the
// format keys it has and a count of the rest, never values (PRODLOG-30).
func TestUnknownSBOMTypeNamesItsShape(t *testing.T) {
	prev := log.GetLogger()
	w := &warnCapture{}
	log.SetLogger(w)
	t.Cleanup(func() { log.SetLogger(prev) })

	var a SBOMAttestor
	_ = a.UnmarshalJSON([]byte(`{"zeta":1,"components":{"secret":"x"},"metadata":{}}`))

	if len(w.lines) != 1 {
		t.Fatalf("want one warning, got %q", w.lines)
	}
	got := w.lines[0]
	if !strings.HasPrefix(got, "Unknown sbom predicate type") || !strings.Contains(got, `top-level keys: "components", "metadata" and 1 other`) {
		t.Fatalf("warning does not name the shape: %q", got)
	}
	if strings.Contains(got, "secret") || strings.Contains(got, "zeta") {
		t.Fatalf("warning must not carry values or unrecognised keys: %q", got)
	}
}

// An object keyed by user data must not put that data in the log: an email
// address as a key reached Loki verbatim before.
func TestUnknownSBOMTypeDoesNotLogEmailKeys(t *testing.T) {
	prev := log.GetLogger()
	w := &warnCapture{}
	log.SetLogger(w)
	t.Cleanup(func() { log.SetLogger(prev) })

	var a SBOMAttestor
	_ = a.UnmarshalJSON([]byte(`{"alice@example.com":{"role":"admin"},"bob.smith@corp.example":1}`))

	if len(w.lines) != 1 {
		t.Fatalf("want one warning, got %q", w.lines)
	}
	got := w.lines[0]
	for _, leak := range []string{"alice", "bob", "@", "example"} {
		if strings.Contains(got, leak) {
			t.Fatalf("warning leaks a key %q: %q", leak, got)
		}
	}
	if !strings.Contains(got, "no recognised keys, 2 other") {
		t.Fatalf("warning does not count the unrecognised keys: %q", got)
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
	if got := topLevelKeys([]byte(`{"bomFormat":"x","specVersion":"1.5"}`)); got != `"bomFormat", "specVersion"` {
		t.Fatalf("all known: got %q", got)
	}
}

// A key that only resembles a format key, or carries one with a control
// character, is counted, never echoed.
func TestTopLevelKeysNeverEchoesDocumentText(t *testing.T) {
	got := topLevelKeys([]byte(`{"line\nlevel=error msg=forged":1,"bomFormat\n":2,"BOMFORMAT":3,"` + strings.Repeat("k", 200) + `":4}`))
	if got != "no recognised keys, 4 other" {
		t.Fatalf("got %q", got)
	}
}

// A document over the cap is not decoded for the warning at all.
func TestTopLevelKeysSkipsOversizedDocument(t *testing.T) {
	big := []byte(`{"alice@example.com":"` + strings.Repeat("x", maxShapeBytes) + `"}`)
	got := topLevelKeys(big)
	if strings.Contains(got, "alice") || !strings.HasPrefix(got, "not inspected") {
		t.Fatalf("got %q", got)
	}
}
