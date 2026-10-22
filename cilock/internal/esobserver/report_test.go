// jade:ring local

package esobserver

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) Report {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := Parse(f)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return r
}

// The reports a real observer wrote on macOS 27.2 (design section 2): only
// the plain run, the set-id syscalls that changed nothing, and the fork
// storm pass; a set-id image and an orphan each fail, naming why.
func TestMeasuredReports(t *testing.T) {
	for _, tc := range []struct {
		file string
		want string // "" passes; else a substring of the one failure
	}{
		{"plain.json", ""},
		{"setid-calls.json", ""},
		{"fork-storm.json", ""},
		{"setuid-image.json", "1 privilege changes"},
		{"setgid-image.json", "1 privilege changes"},
		{"orphan.json", "1 processes outlived the run"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			got := fixture(t, tc.file).Failures()
			switch {
			case tc.want == "" && len(got) != 0:
				t.Fatalf("failures %q, want none", got)
			case tc.want != "" && (len(got) != 1 || !strings.Contains(got[0], tc.want)):
				t.Fatalf("failures %q, want one naming %q", got, tc.want)
			}
		})
	}
}

// The set-id image rows carry the new ids the kernel gave them.
func TestSetIDImageRows(t *testing.T) {
	if c := fixture(t, "setuid-image.json").Changes[0]; c.Kind != "creds" || c.EUID != 0 || c.RUID == 0 {
		t.Fatalf("setuid row %+v, want euid 0 with the real uid kept", c)
	}
	if c := fixture(t, "setgid-image.json").Changes[0]; c.EGID == c.RGID {
		t.Fatalf("setgid row %+v, want egid moved", c)
	}
}

// Every fail-closed row of design section 6, one field at a time from a
// passing report: each must fail on its own, so none is decorative.
func TestFailuresEachField(t *testing.T) {
	for name, mut := range map[string]func(*Report){
		"unavailable":         func(r *Report) { r.Status, r.Reason = StatusUnavailable, "not entitled" },
		"failed":              func(r *Report) { r.Status = StatusFailed },
		"seq not tracked":     func(r *Report) { r.SeqTracked = false },
		"old message version": func(r *Report) { r.MinMessageVersion = 3 },
		"stream started late": func(r *Report) { r.FirstGlobalSeq = 4 },
		"dropped":             func(r *Report) { r.Dropped = 1 },
		"no exec":             func(r *Report) { r.Events.Exec = 0 },
		"no fork":             func(r *Report) { r.Events.Fork = 0 },
		"outlived":            func(r *Report) { r.Outlived = 2 },
		"live overflow":       func(r *Report) { r.LiveOverflow = true },
		"changed":             func(r *Report) { r.PrivilegeChanges, r.ChangesOmitted = 1, 1 },
	} {
		t.Run(name, func(t *testing.T) {
			r := fixture(t, "plain.json")
			mut(&r)
			if len(r.Failures()) == 0 {
				t.Fatal("passed")
			}
		})
	}
}

// Parse refuses anything it cannot read exactly, so a malformed report never
// reaches Failures as a clean one.
func TestParseRefuses(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "setuid-image.json"))
	if err != nil {
		t.Fatal(err)
	}
	var base map[string]any
	if err := json.Unmarshal(b, &base); err != nil {
		t.Fatal(err)
	}
	enc := func(m map[string]any) string { out, _ := json.Marshal(m); return string(out) }
	with := func(k string, v any) string {
		m := map[string]any{}
		for kk, vv := range base {
			m[kk] = vv
		}
		m[k] = v
		return enc(m)
	}
	row := func(kind string) []any {
		return []any{map[string]any{"kind": kind, "pid": 1, "pidversion": 1, "ruid": 0, "euid": 0, "rgid": 0, "egid": 0, "path": ""}}
	}
	many := make([]any, MaxChanges+1)
	for i := range many {
		many[i] = row("creds")[0]
	}
	for name, in := range map[string]string{
		"version 2":       with("v", 2),
		"other observer":  with("observer", "eslogger"),
		"other client":    with("client", "global"),
		"unknown status":  with("status", "ok"),
		"unknown field":   with("note", "x"),
		"unknown kind":    with("changes", row("setuid")),
		"rows over count": with("privilege_changes", 0),
		// A whole report whose counts agree, so only the row bound can refuse
		// it (#14744); TestParseRowBound shows the same report at the bound parses.
		"too many rows": rows(base, many),
		"trailing data": string(b) + `{"v":1}`,
		"trailing ]":    string(b) + "]",
		"trailing }":    string(b) + "}",
		// One row plus a changes_omitted that wraps the sum to the claimed 0.
		"count wraps": func() string {
			m := map[string]any{}
			for k, v := range base {
				m[k] = v
			}
			m["privilege_changes"], m["changes_omitted"] = 0, uint64(1<<64-1)
			return enc(m)
		}(),
		"not json": "Killed: 9",
		"empty":    "",
		// encoding/json folds member names by case and keeps the last of a
		// repeated one, so each would read as "0 dropped" (Codex on #14789).
		"dropped aliased in another case": strings.Replace(string(b), `"dropped":0`, `"dropped":1,"DROPPED":0`, 1),
		"dropped spelled twice":           strings.Replace(string(b), `"dropped":0`, `"dropped":1,"dropped":0`, 1),
		"a nested count aliased":          strings.Replace(string(b), `"exec":`, `"exec":0,"Exec":`, 1),
		"an embedded id aliased":          strings.Replace(string(b), `"euid":0`, `"euid":0,"EUID":501`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(strings.NewReader(in)); err == nil {
				t.Fatal("parsed")
			}
		})
	}
}

// A member that is absent or null, anywhere in the report, is refused: Go
// would decode it as 0 or false, which reads as "nothing dropped, nothing
// changed". Every member of a passing report and of a change row is tried.
func TestParseRefusesAbsentOrNull(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "setuid-image.json"))
	if err != nil {
		t.Fatal(err)
	}
	var base map[string]any
	if err := json.Unmarshal(b, &base); err != nil {
		t.Fatal(err)
	}
	// clone deep-copies base through JSON so each case mutates its own.
	clone := func() map[string]any {
		var m map[string]any
		out, _ := json.Marshal(base)
		_ = json.Unmarshal(out, &m)
		return m
	}
	try := func(name string, mutate func(m map[string]any)) {
		t.Run(name, func(t *testing.T) {
			m := clone()
			mutate(m)
			out, _ := json.Marshal(m)
			if _, err := Parse(strings.NewReader(string(out))); err == nil {
				t.Fatalf("parsed %s", out)
			}
		})
	}
	for k := range base {
		try("absent "+k, func(m map[string]any) { delete(m, k) })
		try("null "+k, func(m map[string]any) { m[k] = nil })
	}
	for _, obj := range []string{"baseline", "events"} {
		for k := range base[obj].(map[string]any) {
			try("absent "+obj+"."+k, func(m map[string]any) { delete(m[obj].(map[string]any), k) })
		}
	}
	for k := range base["changes"].([]any)[0].(map[string]any) {
		try("absent changes[0]."+k, func(m map[string]any) { delete(m["changes"].([]any)[0].(map[string]any), k) })
		try("null changes[0]."+k, func(m map[string]any) { m["changes"].([]any)[0].(map[string]any)[k] = nil })
	}
}

// rows is the report base with exactly rs as its change rows and counts that
// agree with them.
func rows(base map[string]any, rs []any) string {
	m := map[string]any{}
	for k, v := range base {
		m[k] = v
	}
	m["changes"], m["privilege_changes"], m["changes_omitted"] = rs, len(rs), 0
	out, _ := json.Marshal(m)
	return string(out)
}

// The row bound is the only thing between MaxChanges rows and one more: the
// same report parses at the bound and is refused past it.
func TestParseRowBound(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "setuid-image.json"))
	if err != nil {
		t.Fatal(err)
	}
	var base map[string]any
	if err := json.Unmarshal(b, &base); err != nil {
		t.Fatal(err)
	}
	row := base["changes"].([]any)[0]
	at := make([]any, MaxChanges)
	for i := range at {
		at[i] = row
	}
	if _, err := Parse(strings.NewReader(rows(base, at))); err != nil {
		t.Fatalf("%d rows: %v", MaxChanges, err)
	}
	if _, err := Parse(strings.NewReader(rows(base, append(at, row)))); err == nil || !strings.Contains(err.Error(), "bound") {
		t.Fatalf("%d rows: %v, want the row bound", MaxChanges+1, err)
	}
}
