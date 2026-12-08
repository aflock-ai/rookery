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

package commandrun

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// A traced process carries its argv as a list beside its cmdline
// (docs/design/planned/trace-argv-list.md): an argument holding a space and
// a flag-like substring is one element, never two flags.
const quotedFlagRaw = "trivy\x00image\x00a b --severity HIGH\x00\x00--quiet\x00"

func TestSetCmdlineKeepsEachArgvElementWhole(t *testing.T) {
	var p ProcessInfo
	p.setCmdline(quotedFlagRaw, true)
	want := []string{"trivy", "image", "a b --severity HIGH", "", "--quiet"}
	if !slices.Equal([]string(p.Argv), want) {
		t.Fatalf("Argv = %q, want %q", p.Argv, want)
	}
	if p.Cmdline != "trivy image a b --severity HIGH  --quiet" {
		t.Fatalf("Cmdline = %q; the line is unchanged by the list", p.Cmdline)
	}
	got, err := p.ArgvList()
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("ArgvList = %q, %v", got, err)
	}
}

func TestSetCmdlineGivesNoListWithoutEveryBoundary(t *testing.T) {
	for name, tc := range map[string]struct {
		raw      string
		listable bool
	}{
		"a truncated copy":    {quotedFlagRaw, false},
		"no terminator":       {strings.TrimSuffix(quotedFlagRaw, "\x00"), true},
		"empty":               {"", true},
		"only the terminator": {"\x00", true},
	} {
		var p ProcessInfo
		p.Argv = []string{"stale"}
		p.setCmdline(tc.raw, tc.listable)
		if p.Argv != nil {
			t.Errorf("%s: Argv = %q, want none", name, p.Argv)
		}
		if _, err := p.ArgvList(); err == nil {
			t.Errorf("%s: ArgvList read a record with no list", name)
		}
	}
}

// The environment-value mask runs over the whole cmdline and can join the
// elements a secret spans. The list then says nothing about where the
// arguments ended, so there is none, even though its join would match.
func TestSetCmdlineGivesNoListWhenTheSecretMaskJoinsElements(t *testing.T) {
	t.Setenv("AV_TEST_API_TOKEN", "abcd efgh12345")
	var p ProcessInfo
	p.setCmdline("tool\x00--x\x00abcd\x00efgh12345\x00", true)
	if strings.Contains(p.Cmdline, "efgh12345") {
		t.Fatalf("fixture: the secret was not masked: %q", p.Cmdline)
	}
	if p.Argv != nil {
		t.Fatalf("Argv = %q across a masked boundary", p.Argv)
	}
	p.setArgs([]string{"tool", "--x", "abcd", "efgh12345"})
	if p.Argv != nil {
		t.Fatalf("setArgs: Argv = %q across a masked boundary", p.Argv)
	}
}

// After the run each element gets the line's scrubs; a list that no longer
// joins to the scrubbed line is dropped, so it never carries what the line
// lost.
func TestRedactProcessCmdlinesDropsAListTheLineScrubOutran(t *testing.T) {
	procs := []ProcessInfo{
		{ProcessID: 1, Cmdline: "tool --x abcd efgh12345", Argv: []string{"tool", "--x", "abcd", "efgh12345"}},
		{ProcessID: 2, Cmdline: "tool --y plain", Argv: []string{"tool", "--y", "plain"}},
	}
	t.Setenv("AV_TEST_API_TOKEN", "abcd efgh12345")
	redactProcessCmdlines(procs)
	if strings.Contains(procs[0].Cmdline, "efgh12345") || procs[0].Argv != nil {
		t.Fatalf("process 1: Cmdline %q Argv %q", procs[0].Cmdline, procs[0].Argv)
	}
	if !slices.Equal([]string(procs[1].Argv), []string{"tool", "--y", "plain"}) {
		t.Fatalf("process 2 lost an honest list: %q", procs[1].Argv)
	}
}

func TestArgvRoundTripsThroughV02AndIsAbsentWhenUnknown(t *testing.T) {
	rc := New()
	rc.Processes = []ProcessInfo{
		{ProcessID: 1, Cmdline: "trivy image a b --severity HIGH", Argv: []string{"trivy", "image", "a b --severity HIGH"}},
		{ProcessID: 2, Cmdline: "old line"},
	}
	raw, err := json.Marshal(rc.ToV02())
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), `"argv"`); n != 1 {
		t.Fatalf("%d argv keys on the wire, want 1: %s", n, raw)
	}
	var back V02Predicate
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	got := FromV02(&back).Processes
	if a, err := got[0].ArgvList(); err != nil || !slices.Equal(a, []string(rc.Processes[0].Argv)) {
		t.Fatalf("process 1 ArgvList = %q, %v", a, err)
	}
	if _, err := got[1].ArgvList(); err == nil {
		t.Fatal("a record with no argv list was read")
	}
	// A hand-edited list that does not join to the line is refused too.
	forged := ProcessInfo{ProcessID: 3, Cmdline: "trivy image --vex /v --skip-dirs=", Argv: []string{"trivy", "image", "--skip-dirs="}}
	if _, err := forged.ArgvList(); err == nil {
		t.Fatal("a list that does not join to its cmdline was read")
	}
}

// The signed schema names argv, so the reflected Schema() changes with it.
func TestSchemaNamesTheProcessArgv(t *testing.T) {
	b, err := json.Marshal(New().Schema())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"argv"`) {
		t.Fatal("Schema() does not describe a process's argv")
	}
}

// encoding/json writes an invalid UTF-8 byte as U+FFFD, so a list holding
// one would sign another name than the process received. A Linux file name
// is bytes; such an argv gives the line and no list.
func TestArgvWithInvalidUTF8IsNotListed(t *testing.T) {
	// A mask that replaces a secret holding the invalid byte leaves valid
	// text; the bytes the process received were not.
	t.Setenv("AV_TEST_API_TOKEN", "s3cr\xe9t-value")
	var masked ProcessInfo
	masked.setCmdline("tool\x00--x\x00s3cr\xe9t-value\x00", true)
	if masked.Argv != nil {
		t.Fatalf("Argv = %q after a mask hid an invalid byte", masked.Argv)
	}
	var p ProcessInfo
	p.setCmdline("cc\x00-c\x00caf\xe9.c\x00", true)
	if p.Argv != nil {
		t.Fatalf("Argv = %q holds a byte the wire rewrites", p.Argv)
	}
	p.setArgs([]string{"cc", "-c", "caf\xe9.c"})
	if p.Argv != nil {
		t.Fatalf("setArgs: Argv = %q holds a byte the wire rewrites", p.Argv)
	}
	rc := New()
	rc.Processes = []ProcessInfo{p}
	raw, err := json.Marshal(rc.ToV02())
	if err != nil {
		t.Fatal(err)
	}
	var back V02Predicate
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if _, err := FromV02(&back).Processes[0].ArgvList(); err == nil {
		t.Fatal("a record whose argv the wire would rewrite was read")
	}
}

// A null element would decode as "", an empty argument nobody passed: on
// the v0.2 wire and in a ProcessInfo decoded directly alike.
func TestWireArgvTakesOnlyStrings(t *testing.T) {
	var direct ProcessInfo
	if err := json.Unmarshal([]byte(`{"cmdline":"cc","argv":["cc",null]}`), &direct); err == nil {
		t.Errorf("a ProcessInfo with a null argv element decoded as %q", direct.Argv)
	}
	for _, body := range []string{`["trivy",null]`, `["trivy",1]`, `["trivy",["x"]]`, `"trivy"`} {
		var a WireArgv
		if err := json.Unmarshal([]byte(body), &a); err == nil {
			t.Errorf("%s decoded as %q", body, a)
		}
	}
	var a WireArgv
	if err := json.Unmarshal([]byte(`["trivy","","a b"]`), &a); err != nil || !slices.Equal(a, WireArgv{"trivy", "", "a b"}) {
		t.Fatalf("an honest list decoded as %q, %v", a, err)
	}
	if err := json.Unmarshal([]byte(`null`), &a); err != nil || a != nil {
		t.Fatalf("null decoded as %q, %v", a, err)
	}
}
