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

package pathenc

import (
	"bytes"
	"encoding/json"
	"path"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"
)

// The names tracecheck's paths family creates (scenarios/scen.c fam_paths),
// with the wire form oracle.cilock_path() documents for each.
var oddNames = []struct {
	raw  string
	wire string
}{
	{"\xff\xfe\xc3\x28nonutf8", `\xFF\xFE\xC3(nonutf8`},
	{"nl\nname", "nl\nname"},
	{"\x01\x02ctl", "\x01\x02ctl"},
	{"a\\b", `a\\b`},
	{"sp ace", "sp ace"},
}

func TestSanitizePathWireForm(t *testing.T) {
	for _, n := range oddNames {
		got := SanitizePath([]byte(n.raw))
		if got != n.wire {
			t.Errorf("SanitizePath(%q) = %q, want %q", n.raw, got, n.wire)
		}
		if back := UnsanitizePath(got); !bytes.Equal(back, []byte(n.raw)) {
			t.Errorf("UnsanitizePath(%q) = %q, want %q", got, back, n.raw)
		}
		b, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsRune(string(b), utf8.RuneError) || strings.Contains(string(b), `\u`+"fffd") {
			t.Errorf("json of %q carries U+FFFD: %s", n.raw, b)
		}
	}
}

// The eBPF backend joins a sanitized base (a readlink of /proc/<pid>/cwd)
// with a sanitized relative event path. That is only right if sanitizing the
// parts and joining gives what sanitizing the joined bytes gives, which holds
// because the escape is per rune and a '/' is always a rune boundary. The
// invariant is about Linux '/' paths, so the join is path.Join: filepath.Join
// on Windows writes '\' separators, which the escape then doubles in the
// whole and not between the parts.
func TestSanitizePathCommutesWithJoin(t *testing.T) {
	for _, dir := range oddNames {
		for _, name := range oddNames {
			rawDir := "/tmp/" + dir.raw
			whole := SanitizePath([]byte(path.Join(rawDir, "x", name.raw)))
			parts := path.Join(SanitizePath([]byte(rawDir)), "x", SanitizePath([]byte(name.raw)))
			if whole != parts {
				t.Errorf("join(%q, %q): sanitized whole %q, joined parts %q", rawDir, name.raw, whole, parts)
			}
		}
	}
}

func TestOSPathInvertsSanitize(t *testing.T) {
	for _, n := range oddNames {
		if got := OSPath(SanitizePath([]byte(n.raw))); got != n.raw {
			t.Errorf("OSPath(SanitizePath(%q)) = %q", n.raw, got)
		}
	}
	if p := "/usr/bin/git"; OSPath(p) != p {
		t.Errorf("OSPath changed a plain path")
	}
}

// Recorded and OS are the platform rule: Linux tracers record the sanitized
// form, every other platform's tracer the raw name, so a raw name with a
// backslash elsewhere (a Windows path) is never rewritten.
func TestRecordedFormIsLinuxOnly(t *testing.T) {
	raw := "C:\\work\\a\xffb"
	got := Recorded(raw)
	if runtime.GOOS == "linux" {
		if got != SanitizePath([]byte(raw)) || OS(got) != raw {
			t.Fatalf("Recorded(%q) = %q, OS back %q", raw, got, OS(got))
		}
		return
	}
	if got != raw || OS(raw) != raw {
		t.Fatalf("off Linux the recorded form is the raw name: %q, %q", got, OS(raw))
	}
}
