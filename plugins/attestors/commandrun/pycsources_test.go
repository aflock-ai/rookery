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
	"encoding/binary"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// A split-step Python build reads __pycache__/<mod>.<tag>.pyc and never the
// .py; the process record carries, per such read, the .pyc's header and the
// sibling .py as found at Finalize (docs/design/planned/pyc-source-record.md).

// The fixtures are CPython 3.15's own output for testdata/pyc/m.py ("x = 1\n"),
// written by py_compile with each invalidation mode. They are stored as
// .pyc-bytes because the repository ignores *.pyc.
const (
	fixtureMagic   = 3666
	fixtureMtime   = 1795462523
	fixtureSize    = 6
	fixtureSrcHash = "a8abdb6f34c441fd" // _imp.source_hash(magic|0x0A0D0000, b"x = 1\n").hex()
)

func pycFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/pyc/" + name + ".pyc-bytes")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func pyc32(n uint32) *uint32 { return &n }
func pyc64(n uint64) *uint64 { return &n }

// header is a 16-byte PEP 552 header: magic, "\r\n", flags, then two words.
func header(magic uint16, crlf string, flags, w1, w2 uint32) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint16(b[0:], magic)
	copy(b[2:4], crlf)
	binary.LittleEndian.PutUint32(b[4:], flags)
	binary.LittleEndian.PutUint32(b[8:], w1)
	binary.LittleEndian.PutUint32(b[12:], w2)
	return b
}

// Each header shape is parsed or refused; nothing is guessed. The hash-based
// header's srcHash is the eight bytes CPython wrote, which are its
// _imp.source_hash of the source keyed by the full four-byte magic.
func TestPycHeaderShapes(t *testing.T) {
	ts, checked, unchecked := pycFixture(t, "m.ts"), pycFixture(t, "m.checked"), pycFixture(t, "m.unchecked")
	py36 := append(header(3379, "\r\n", 0, fixtureSize, 0)[:12], ts[16:]...) // 3.6: 12-byte header, mtime 0
	for name, c := range map[string]struct {
		b    []byte
		want pycFacts
	}{
		"timestamp":                 {ts, pycFacts{Magic: pyc32(fixtureMagic), Flags: pyc32(0), SrcMtime: pyc32(fixtureMtime), SrcSize: pyc32(fixtureSize)}},
		"checked hash":              {checked, pycFacts{Magic: pyc32(fixtureMagic), Flags: pyc32(3), SrcHash: fixtureSrcHash}},
		"unchecked hash":            {unchecked, pycFacts{Magic: pyc32(fixtureMagic), Flags: pyc32(1), SrcHash: fixtureSrcHash}},
		"under 16 bytes":            {ts[:15], pycFacts{PycUnread: pycUnparsedHeader}},
		"empty":                     {nil, pycFacts{PycUnread: pycUnparsedHeader}},
		"magic below 3.7":           {header(3391, "\r\n", 0, 1, 1), pycFacts{PycUnread: pycUnparsedHeader}},
		"magic past the range":      {header(4000, "\r\n", 0, 1, 1), pycFacts{PycUnread: pycUnparsedHeader}},
		"no crlf":                   {header(3531, "\n\r", 0, 1, 1), pycFacts{PycUnread: pycUnparsedHeader}},
		"an unknown flag bit":       {header(3531, "\r\n", 4, 1, 1), pycFacts{PycUnread: pycUnparsedHeader}},
		"a 3.6 pyc with mtime 0":    {py36, pycFacts{PycUnread: pycUnparsedHeader}},
		"lowest PEP 552 magic":      {header(3392, "\r\n", 0, 7, 8), pycFacts{Magic: pyc32(3392), Flags: pyc32(0), SrcMtime: pyc32(7), SrcSize: pyc32(8)}},
		"timestamp, zero-size .py":  {header(3999, "\r\n", 0, 0, 0), pycFacts{Magic: pyc32(3999), Flags: pyc32(0), SrcMtime: pyc32(0), SrcSize: pyc32(0)}},
		"check_source without hash": {header(3531, "\r\n", 2, 5, 6), pycFacts{Magic: pyc32(3531), Flags: pyc32(2), SrcMtime: pyc32(5), SrcSize: pyc32(6)}},
	} {
		var got pycFacts
		got.setHeader(c.b)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %s, want %s", name, factsString(got), factsString(c.want))
		}
	}
}

func factsString(f pycFacts) string {
	b, _ := json.Marshal(f)
	return string(b)
}

// Only <dir>/__pycache__/<name>.<tag>[.opt-<1|2>].pyc is a .pyc read whose
// source is recorded, and its sibling is <dir>/<name>.py.
func TestPycSiblingMatchesOnlyTheNamedShapes(t *testing.T) {
	for path, want := range map[string]string{
		"/v/requests/__pycache__/api.cpython-312.pyc":       "/v/requests/api.py",
		"/v/requests/__pycache__/api.cpython-312.opt-1.pyc": "/v/requests/api.py",
		"/v/requests/__pycache__/api.cpython-312.opt-2.pyc": "/v/requests/api.py",
		"/v/requests/__pycache__/api.pypy310.pyc":           "/v/requests/api.py",
		"/v/x/__pycache__/a.b.cpython-39.pyc":               "/v/x/a.b.py",
	} {
		if got, ok := pycSibling(path); !ok || got != want {
			t.Errorf("%s: sibling %q, %v; want %q", path, got, ok, want)
		}
	}
	for _, path := range []string{
		"/v/requests/api.pyc",                               // outside __pycache__
		"/v/requests/__pycache__/api.pyc",                   // no tag
		"/v/requests/__pycache__/api.cpython-312.opt-3.pyc", // no opt-3
		"/v/requests/__pycache__/api.CPython-312.pyc",       // tag is lowercase
		"/v/requests/__pycache__/sub/api.cpython-312.pyc",   // not directly under it
		"/outside/api.cpython-312.pyc",                      // a symlink's target, outside any __pycache__
		"__pycache__/api.cpython-312.pyc",                   // no directory
		"/v/requests/__pycache__/api.cpython-312.py",
	} {
		if got, ok := pycSibling(path); ok {
			t.Errorf("%s matched, sibling %q", path, got)
		}
	}
}

// pycEntries is one entry of each shape the reader names.
func pycEntries() []PycSource {
	const pyc, py = "/v/r/__pycache__/api.cpython-312.pyc", "/v/r/api.py"
	found := pycFacts{PySize: pyc64(0), PyMtime: pyc64(1732060800), PyAt: pyAtFinalize}
	ts := pycFacts{Magic: pyc32(3531), Flags: pyc32(0), SrcMtime: pyc32(0), SrcSize: pyc32(0)}
	with := func(a, b pycFacts) pycFacts {
		a.Py, a.PyError, a.PySize, a.PyMtime, a.PyAt = b.Py, b.PyError, b.PySize, b.PyMtime, b.PyAt
		return a
	}
	return []PycSource{
		{Path: pyc, PyPath: py, PyDigest: sha(hex64), pycFacts: with(ts, found)},
		{Path: pyc, PyPath: py, PyDigest: sha(hex64), pycFacts: with(pycFacts{Magic: pyc32(3531), Flags: pyc32(3), SrcHash: fixtureSrcHash}, found)},
		{Path: pyc, PyPath: py, pycFacts: with(ts, pycFacts{Py: pyAbsent})},
		{Path: pyc, PyPath: py, pycFacts: with(pycFacts{PycUnread: pycChangedSinceRead}, pycFacts{Py: pyUnread, PyError: readSymlink})},
		{Path: pyc, PyPath: py, pycFacts: with(pycFacts{PycUnread: pycUnreadWord, PycError: readENOENT}, pycFacts{Py: pyUnread, PyError: readEACCES})},
		{Path: pyc, PyPath: py, pycFacts: with(pycFacts{PycUnread: pycUnparsedHeader}, pycFacts{Py: pyAbsent})},
	}
}

// Every shape round-trips through the v0.2 interner, zero values included:
// a flags word of 0 and an empty .py are values, not absences.
func TestPycSourcesRoundTripThroughV02(t *testing.T) {
	rc := New()
	rc.Processes = []ProcessInfo{{ProcessID: 3, PycSources: pycEntries(), PycSourcesOmitted: 2}}
	raw, err := json.Marshal(rc.ToV02())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"flags":0`) || !strings.Contains(string(raw), `"pySize":0`) {
		t.Fatalf("a zero header or size field was dropped: %s", raw)
	}
	back := New()
	if err := back.UnmarshalJSON(raw); err != nil {
		t.Fatalf("the decoder refused what the encoder wrote: %v", err)
	}
	got := back.Processes[0]
	if !reflect.DeepEqual(got.PycSources, rc.Processes[0].PycSources) || got.PycSourcesOmitted != 2 {
		t.Fatalf("round trip:\n got %+v omitted %d\nwant %+v", got.PycSources, got.PycSourcesOmitted, rc.Processes[0].PycSources)
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	e := generic["processes"].([]any)[0].(map[string]any)["pycSources"].([]any)[0].(map[string]any)
	for _, k := range []string{"pathId", "pyPathId", "pyDigestId", "magic", "flags", "srcMtime", "srcSize", "pySize", "pyMtime", "pyAt"} {
		if _, ok := e[k]; !ok {
			t.Errorf("the timestamp entry has no %s: %v", k, e)
		}
	}
	if len(e) != 10 {
		t.Errorf("the timestamp entry carries other keys: %v", e)
	}
}

// pycBody is a v0.2 body whose process 1 carries entry; path 0 is a .pyc,
// path 1 its sibling, path 2 another .py, digest 0 a sha256 and digest 1 not.
func pycBody(entry string) string {
	return `{"paths":["/v/r/__pycache__/api.cpython-312.pyc","/v/r/api.py","/v/other.py"],` +
		`"digests":[{"digests":{"sha256":"` + hex64 + `"}},{"digests":{"sha1":"` + strings.Repeat("1", 40) + `"}}],` +
		`"processes":[{"processid":1,"pycSources":[` + entry + `]}]}`
}

// The decoder refuses what the reader refuses: any key or combination the
// design does not name, a reference outside the tables, a .py that is not the
// sibling, a .py digest that is not a sha256.
func TestPycSourcesAreDecodedStrictly(t *testing.T) {
	const ok = `{"pathId":0,"pyPathId":1,"magic":3531,"flags":0,"srcMtime":1,"srcSize":2,"pyDigestId":0,"pySize":2,"pyMtime":1,"pyAt":"finalize"}`
	if err := New().UnmarshalJSON([]byte(pycBody(ok))); err != nil {
		t.Fatalf("a valid entry: %v", err)
	}
	if err := New().UnmarshalJSON([]byte(pycBody(`{"pathId":0,"pyPathId":1,"pycUnread":"unread","pycError":"torn","py":"absent"}`))); err != nil {
		t.Fatalf("a valid unread entry: %v", err)
	}
	for name, entry := range map[string]string{
		"an extra key":            strings.Replace(ok, `"pathId":0`, `"pathId":0,"verdict":"consistent"`, 1),
		"a case-folded key":       strings.Replace(ok, `"pathId"`, `"PathId"`, 1),
		"a key twice":             strings.Replace(ok, `"pathId":0`, `"pathId":0,"pathId":0`, 1),
		"no pathId":               strings.Replace(ok, `"pathId":0,`, ``, 1),
		"no pyPathId":             strings.Replace(ok, `"pyPathId":1,`, ``, 1),
		"pathId off the table":    strings.Replace(ok, `"pathId":0`, `"pathId":9`, 1),
		"a null magic":            strings.Replace(ok, `"magic":3531`, `"magic":null`, 1),
		"a string magic":          strings.Replace(ok, `"magic":3531`, `"magic":"3531"`, 1),
		"magic of 3.6":            strings.Replace(ok, `"magic":3531`, `"magic":3379`, 1),
		"flag bit above 1":        strings.Replace(ok, `"flags":0`, `"flags":4`, 1),
		"mtime past 32 bits":      strings.Replace(ok, `"srcMtime":1`, `"srcMtime":4294967296`, 1),
		"a negative size":         strings.Replace(ok, `"srcSize":2`, `"srcSize":-2`, 1),
		"timestamp with a hash":   strings.Replace(ok, `"srcSize":2`, `"srcSize":2,"srcHash":"0123456789abcdef"`, 1),
		"hash flag with mtime":    strings.Replace(ok, `"flags":0`, `"flags":1`, 1),
		"header and unread":       strings.Replace(ok, `"pathId":0`, `"pathId":0,"pycUnread":"unparsed-header"`, 1),
		"pyc not under pycache":   strings.Replace(pycBody(ok), `__pycache__/api.cpython-312.pyc`, `api.pyc`, 1),
		"py not the sibling":      strings.Replace(ok, `"pyPathId":1`, `"pyPathId":2`, 1),
		"py digest not a sha256":  strings.Replace(ok, `"pyDigestId":0`, `"pyDigestId":1`, 1),
		"py digest off the table": strings.Replace(ok, `"pyDigestId":0`, `"pyDigestId":2`, 1),
		"py found without pyAt":   strings.Replace(ok, `,"pyAt":"finalize"`, ``, 1),
		"py read at another time": strings.Replace(ok, `"pyAt":"finalize"`, `"pyAt":"read"`, 1),
		"py found and absent":     strings.Replace(ok, `"pyAt":"finalize"`, `"pyAt":"finalize","py":"absent"`, 1),
		"pyError without py":      strings.Replace(ok, `"pyAt":"finalize"`, `"pyAt":"finalize","pyError":"enoent"`, 1),
		"neither pyc form":        `{"pathId":0,"pyPathId":1,"py":"absent"}`,
		"neither py form":         `{"pathId":0,"pyPathId":1,"pycUnread":"unparsed-header"}`,
		"unread with no error":    `{"pathId":0,"pyPathId":1,"pycUnread":"unread","py":"absent"}`,
		"changed with an error":   `{"pathId":0,"pyPathId":1,"pycUnread":"changed-since-read","pycError":"torn","py":"absent"}`,
		"a stale verdict":         `{"pathId":0,"pyPathId":1,"pycUnread":"stale","py":"absent"}`,
		"an unknown class":        `{"pathId":0,"pyPathId":1,"pycUnread":"unread","pycError":"eio","py":"absent"}`,
		"a pyc symlink class":     `{"pathId":0,"pyPathId":1,"pycUnread":"unread","pycError":"symlink","py":"absent"}`,
		"py absent with an error": `{"pathId":0,"pyPathId":1,"pycUnread":"unparsed-header","py":"absent","pyError":"enoent"}`,
		"an empty pycUnread":      strings.Replace(ok, `"pathId":0`, `"pathId":0,"pycUnread":""`, 1),
		"an empty py":             strings.Replace(ok, `"pathId":0`, `"pathId":0,"py":""`, 1),
		"py unread with no error": `{"pathId":0,"pyPathId":1,"pycUnread":"unparsed-header","py":"unread"}`,
	} {
		body := entry
		if !strings.HasPrefix(entry, `{"paths"`) {
			body = pycBody(entry)
		}
		if err := New().UnmarshalJSON([]byte(body)); err == nil {
			t.Errorf("%s: CommandRun decoded it", name)
		}
		if _, err := decodeTraceBody([]byte(`{"_meta":{"version":"v0.2"},` + body[1:])); err == nil {
			t.Errorf("%s: the companion decoded", name)
		}
	}
	for name, proc := range map[string]string{
		"a negative omitted count": `{"processid":1,"pycSourcesOmitted":-1}`,
		"a null omitted count":     `{"processid":1,"pycSourcesOmitted":null}`,
		"a fractional count":       `{"processid":1,"pycSourcesOmitted":1.5}`,
		"a string count":           `{"processid":1,"pycSourcesOmitted":"1"}`,
		"a misspelled list":        `{"processid":1,"PycSources":[]}`,
		"a misspelled count":       `{"processid":1,"pycsourcesomitted":1}`,
	} {
		if err := New().UnmarshalJSON([]byte(`{"paths":[],"digests":[],"processes":[` + proc + `]}`)); err == nil {
			t.Errorf("%s: CommandRun decoded it", name)
		}
	}
}

// A whole count is read as pushpolicy reads it: 1.0 is 1.
func TestPycSourcesOmittedTakesAWholeNumber(t *testing.T) {
	rc := New()
	if err := rc.UnmarshalJSON([]byte(`{"paths":[],"digests":[],"processes":[{"processid":1,"pycSourcesOmitted":2.0}]}`)); err != nil || rc.Processes[0].PycSourcesOmitted != 2 {
		t.Fatalf("got %+v, %v", rc.Processes, err)
	}
}

// The published schema describes both process fields and every entry key.
func TestSchemaDescribesPycSources(t *testing.T) {
	defs := New().Schema().Definitions
	for _, k := range []string{"pycSources", "pycSourcesOmitted"} {
		if _, ok := defs["V02Process"].Properties.Get(k); !ok {
			t.Errorf("V02Process has no %s", k)
		}
	}
	for k := range pycSourceFields {
		if _, ok := defs["V02PycSource"].Properties.Get(k); !ok {
			t.Errorf("V02PycSource has no %s", k)
		}
	}
}

// Over the cap is not a record the producer writes.
func TestPycSourcesOverTheCapAreRefused(t *testing.T) {
	const one = `{"pathId":0,"pyPathId":1,"pycUnread":"unparsed-header","py":"absent"}`
	entries := strings.Repeat(one+",", maxPycSources) + one
	if err := New().UnmarshalJSON([]byte(pycBody(entries))); err == nil {
		t.Error("4,097 entries decoded")
	}
	entries = strings.Repeat(one+",", maxPycSources-1) + one
	if err := New().UnmarshalJSON([]byte(pycBody(entries))); err != nil {
		t.Errorf("4,096 entries: %v", err)
	}
}

// The header is the first 16 bytes of the stream the digest covers, however
// the copy splits it.
func TestHeadTapKeepsTheFirstSixteenBytes(t *testing.T) {
	var h headTap
	for _, p := range []string{"0123", "456789abcd", "efXYZ", "more"} {
		if n, err := h.Write([]byte(p)); n != len(p) || err != nil {
			t.Fatalf("Write(%q) = %d, %v", p, n, err)
		}
	}
	if string(h.b) != "0123456789abcdef" {
		t.Fatalf("kept %q", h.b)
	}
}
