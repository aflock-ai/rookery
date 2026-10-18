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

package nodeevidence

import (
	"bytes"
	"encoding/json"
	"testing"
)

// TestBoundaryDigest: the golden value, and what does and does not move it.
func TestBoundaryDigest(t *testing.T) {
	d := func(p Profile) string {
		t.Helper()
		s, err := BoundaryDigest(p)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	p := exampleProfile()
	if got := d(p); got != goldenBoundary {
		t.Fatalf("boundary digest %s, want %s", got, goldenBoundary)
	}
	p.BoundarySHA256 = hex64("f")
	if d(p) != goldenBoundary {
		t.Fatal("the stored boundary_sha256 entered its own digest")
	}
	widened := exampleProfile()
	widened.Dropins[0].Directives = append(widened.Dropins[0].Directives, Directive{"Service", "PrivateNetwork", "no"})
	if d(widened) == goldenBoundary {
		t.Fatal("a drop-in directive did not move the digest")
	}
	if d(exampleProfile()) != goldenBoundary {
		t.Fatal("BoundaryDigest mutated its argument's drop-ins")
	}
	none, empty := exampleProfile(), exampleProfile()
	none.Dropins, empty.Dropins = nil, []Dropin{}
	if d(none) != d(empty) {
		t.Fatal("nil and empty drop-in lists digest differently")
	}
	bad := exampleProfile()
	bad.Dropins[0].Path = "/etc/\xff"
	if _, err := BoundaryDigest(bad); err == nil {
		t.Fatal("invalid UTF-8 was digested (json.Marshal would have rewritten it)")
	}
}

// TestDigestHelpers: goldens from the independent implementation, argv order
// matters, environment order and duplicates do not, and RFC 8785 orders keys
// by UTF-16 code units, not by code point.
func TestDigestHelpers(t *testing.T) {
	if got, _ := ArgvDigest([]string{"claude", "-p", "fix the \"bug\"\n"}); got != "fa1f5264a6229953dbd62b996e7b7ff726e130c0791aec64879b3fe0cd844465" {
		t.Fatalf("argv digest %s", got)
	}
	a, _ := ArgvDigest([]string{"a", "b"})
	b, _ := ArgvDigest([]string{"b", "a"})
	if a == b {
		t.Fatal("argv order did not move the digest")
	}
	if got, _ := EnvNamesDigest([]string{"TERM", "PATH", "HOME", "PATH"}); got != "a598f210ef1db0cd82215907e8e782e662c8dadc5036758941c72c57af999e00" {
		t.Fatalf("env digest %s", got)
	}
	var buf bytes.Buffer
	if err := jcs(&buf, map[string]any{"｡": "\x1f\t<&>", "\U0001F600": true, "a": nil}); err != nil {
		t.Fatal(err)
	}
	if want := "{\"a\":null,\"\U0001F600\":true,\"｡\":\"\\u001f\\t<&>\"}"; buf.String() != want {
		t.Fatalf("jcs %q, want %q", buf.String(), want)
	}
	if err := jcs(&buf, json.Number("1")); err == nil {
		t.Fatal("a number was canonicalized; these digests never carry one")
	}
}
