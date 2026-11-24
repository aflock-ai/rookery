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
	"crypto"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

var pycTestHashes = []cryptoutil.DigestValue{{Hash: crypto.SHA256}}

// pycTree is <root>/pkg/__pycache__/m.cpython-315.pyc holding pyc, and
// <root>/pkg/m.py holding the fixture source.
func pycTree(t *testing.T, pyc []byte) (pycPath, pyPath string) {
	t.Helper()
	pkg := filepath.Join(t.TempDir(), "pkg")
	if err := os.MkdirAll(filepath.Join(pkg, "__pycache__"), 0o755); err != nil {
		t.Fatal(err)
	}
	pycPath, pyPath = filepath.Join(pkg, "__pycache__", "m.cpython-315.pyc"), filepath.Join(pkg, "m.py")
	src, err := os.ReadFile("testdata/pyc/m.py")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pycPath, pyc, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pyPath, src, 0o644); err != nil {
		t.Fatal(err)
	}
	return pycPath, pyPath
}

// buildRead is the digest the build's read of path recorded.
func buildRead(t *testing.T, path string) cryptoutil.DigestSet {
	t.Helper()
	d, err := cryptoutil.CalculateDigestSetFromFile(path, pycTestHashes)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// one collects the single entry for pyc, read as the build read it.
func onePyc(t *testing.T, pyc string, read cryptoutil.DigestSet) PycSource {
	t.Helper()
	got, omitted := collectPycSources(map[string]cryptoutil.DigestSet{pyc: read}, pycTestHashes)
	if len(got) != 1 || omitted != 0 {
		t.Fatalf("got %d entries, %d omitted, want 1 and 0", len(got), omitted)
	}
	return got[0]
}

// unreadable makes p mode 000, and skips when this process can still open
// it (CAP_DAC_OVERRIDE): the probe is the operation, not the uid.
func unreadable(t *testing.T, p string) {
	t.Helper()
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(p); err == nil {
		_ = f.Close()
		t.Skip("this process reads a mode-000 file")
	}
}

func pyFound(t *testing.T, py string) pycFacts {
	t.Helper()
	fi, err := os.Stat(py)
	if err != nil {
		t.Fatal(err)
	}
	return pycFacts{PySize: pyc64(uint64(fi.Size())), PyMtime: pyc64(uint64(fi.ModTime().Unix())), PyAt: pyAtFinalize}
}

func headerOnly(f pycFacts) pycFacts {
	f.Py, f.PyError, f.PySize, f.PyMtime, f.PyAt = "", "", nil, nil, ""
	return f
}

func pyOnly(f pycFacts) pycFacts {
	return pycFacts{Py: f.Py, PyError: f.PyError, PySize: f.PySize, PyMtime: f.PyMtime, PyAt: f.PyAt}
}

// A .pyc the build read, still those bytes at Finalize, gives its header, and
// its .py gives a digest, size and mtime labelled finalize.
func TestPycSourceRecordsTheHeaderAndTheSibling(t *testing.T) {
	for name, c := range map[string]struct {
		fixture string
		want    pycFacts
	}{
		"timestamp":      {"m.ts", pycFacts{Magic: pyc32(fixtureMagic), Flags: pyc32(0), SrcMtime: pyc32(fixtureMtime), SrcSize: pyc32(fixtureSize)}},
		"checked hash":   {"m.checked", pycFacts{Magic: pyc32(fixtureMagic), Flags: pyc32(3), SrcHash: fixtureSrcHash}},
		"unchecked hash": {"m.unchecked", pycFacts{Magic: pyc32(fixtureMagic), Flags: pyc32(1), SrcHash: fixtureSrcHash}},
	} {
		pyc, py := pycTree(t, pycFixture(t, c.fixture))
		got := onePyc(t, pyc, buildRead(t, pyc))
		if got.Path != pyc || got.PyPath != py {
			t.Errorf("%s: paths %s, %s", name, got.Path, got.PyPath)
		}
		if h := headerOnly(got.pycFacts); !reflect.DeepEqual(h, c.want) {
			t.Errorf("%s: header %s, want %s", name, factsString(h), factsString(c.want))
		}
		if p := pyOnly(got.pycFacts); !reflect.DeepEqual(p, pyFound(t, py)) {
			t.Errorf("%s: py %s, want %s", name, factsString(p), factsString(pyFound(t, py)))
		}
		if !got.PyDigest.Equal(buildRead(t, py)) {
			t.Errorf("%s: py digest %v", name, got.PyDigest)
		}
	}
}

// A header the parser refuses is unparsed-header, never a guess; the .py half
// is still recorded.
func TestPycSourceRefusesAnUnparsedHeader(t *testing.T) {
	pyc, py := pycTree(t, header(3379, "\r\n", 0, fixtureSize, 0))
	got := onePyc(t, pyc, buildRead(t, pyc))
	if h := headerOnly(got.pycFacts); !reflect.DeepEqual(h, pycFacts{PycUnread: pycUnparsedHeader}) {
		t.Errorf("header %s", factsString(h))
	}
	if p := pyOnly(got.pycFacts); !reflect.DeepEqual(p, pyFound(t, py)) {
		t.Errorf("py %s", factsString(p))
	}
}

// The .py half: absent is a fact, unreadable is a different one, and a
// symlink is never followed.
func TestPycSourcePyHalf(t *testing.T) {
	t.Run("absent", func(t *testing.T) {
		pyc, py := pycTree(t, pycFixture(t, "m.ts"))
		if err := os.Remove(py); err != nil {
			t.Fatal(err)
		}
		got := onePyc(t, pyc, buildRead(t, pyc))
		if got.Magic == nil || !reflect.DeepEqual(pyOnly(got.pycFacts), pycFacts{Py: pyAbsent}) || got.PyDigest != nil {
			t.Errorf("got %s %v, want the header and py absent", factsString(got.pycFacts), got.PyDigest)
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		pyc, py := pycTree(t, pycFixture(t, "m.ts"))
		unreadable(t, py)
		got := onePyc(t, pyc, buildRead(t, pyc))
		if !reflect.DeepEqual(pyOnly(got.pycFacts), pycFacts{Py: pyUnread, PyError: readEACCES}) {
			t.Errorf("got %s", factsString(got.pycFacts))
		}
	})
	t.Run("a symlink out of the tree", func(t *testing.T) {
		pyc, py := pycTree(t, pycFixture(t, "m.ts"))
		outside := filepath.Join(t.TempDir(), "elsewhere.py")
		if err := os.WriteFile(outside, []byte("x = 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(py); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, py); err != nil {
			t.Fatal(err)
		}
		got := onePyc(t, pyc, buildRead(t, pyc))
		if !reflect.DeepEqual(pyOnly(got.pycFacts), pycFacts{Py: pyUnread, PyError: readSymlink}) || got.PyDigest != nil {
			t.Errorf("got %s %v: the target's bytes were taken for the .py", factsString(got.pycFacts), got.PyDigest)
		}
	})
	t.Run("not a regular file", func(t *testing.T) {
		pyc, py := pycTree(t, pycFixture(t, "m.ts"))
		if err := os.Remove(py); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(py, 0o644); err != nil {
			t.Fatal(err)
		}
		got := onePyc(t, pyc, buildRead(t, pyc))
		if !reflect.DeepEqual(pyOnly(got.pycFacts), pycFacts{Py: pyUnread, PyError: readNotRegular}) {
			t.Errorf("got %s", factsString(got.pycFacts))
		}
	})
}

// The .pyc half is bound to the build's read by digest: other bytes at the
// path give no header, and a read that fails is unread with its class.
func TestPycSourceIsBoundToTheBuildsRead(t *testing.T) {
	t.Run("rewritten since the read", func(t *testing.T) {
		pyc, _ := pycTree(t, pycFixture(t, "m.ts"))
		read := buildRead(t, pyc)
		if err := os.WriteFile(pyc, pycFixture(t, "m.checked"), 0o644); err != nil {
			t.Fatal(err)
		}
		got := onePyc(t, pyc, read)
		if h := headerOnly(got.pycFacts); !reflect.DeepEqual(h, pycFacts{PycUnread: pycChangedSinceRead}) {
			t.Errorf("got %s: a header from bytes the build never read", factsString(h))
		}
	})
	t.Run("removed", func(t *testing.T) {
		pyc, _ := pycTree(t, pycFixture(t, "m.ts"))
		read := buildRead(t, pyc)
		if err := os.Remove(pyc); err != nil {
			t.Fatal(err)
		}
		got := onePyc(t, pyc, read)
		if h := headerOnly(got.pycFacts); !reflect.DeepEqual(h, pycFacts{PycUnread: pycUnreadWord, PycError: readENOENT}) {
			t.Errorf("got %s", factsString(h))
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		pyc, _ := pycTree(t, pycFixture(t, "m.ts"))
		read := buildRead(t, pyc)
		unreadable(t, pyc)
		got := onePyc(t, pyc, read)
		if h := headerOnly(got.pycFacts); !reflect.DeepEqual(h, pycFacts{PycUnread: pycUnreadWord, PycError: readEACCES}) {
			t.Errorf("got %s", factsString(h))
		}
	})
	t.Run("no digest recorded", func(t *testing.T) {
		pyc, _ := pycTree(t, pycFixture(t, "m.ts"))
		if got, _ := collectPycSources(map[string]cryptoutil.DigestSet{pyc: nil}, pycTestHashes); len(got) != 0 {
			t.Errorf("an open with no digest was recorded: %+v", got)
		}
	})
	t.Run("a path that is not a pycache pyc", func(t *testing.T) {
		pyc, _ := pycTree(t, pycFixture(t, "m.ts"))
		plain := filepath.Join(filepath.Dir(filepath.Dir(pyc)), "m.pyc")
		if err := os.Rename(pyc, plain); err != nil {
			t.Fatal(err)
		}
		if got, _ := collectPycSources(map[string]cryptoutil.DigestSet{plain: buildRead(t, plain)}, pycTestHashes); len(got) != 0 {
			t.Errorf("a .pyc outside __pycache__ was recorded: %+v", got)
		}
	})
}

// 4,097 distinct .pyc reads give the first 4,096 in byte order of the path
// and pycSourcesOmitted 1, whatever order the reads were recorded in, and
// the record round-trips through the v0.2 interner.
func TestPycSourcesCapAtFourThousandNinetySix(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, "__pycache__")
	if err := os.Mkdir(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	b := pycFixture(t, "m.ts")
	read := buildRead(t, writePycFile(t, filepath.Join(cache, "probe"), b))
	paths := make([]string, 0, maxPycSources+1)
	for i := range maxPycSources + 1 {
		p := filepath.Join(cache, fmt.Sprintf("m%05d.cpython-315.pyc", i))
		writePycFile(t, p, b)
		paths = append(paths, p)
	}
	forward, reverse := map[string]cryptoutil.DigestSet{}, map[string]cryptoutil.DigestSet{}
	for _, p := range paths {
		forward[p] = read
	}
	for _, p := range slices.Backward(paths) {
		reverse[p] = read
	}
	a, omittedA := collectPycSources(forward, pycTestHashes)
	z, omittedZ := collectPycSources(reverse, pycTestHashes)
	if len(a) != maxPycSources || omittedA != 1 || omittedZ != 1 || !reflect.DeepEqual(a, z) {
		t.Fatalf("got %d entries, omitted %d and %d, same in both orders: %v", len(a), omittedA, omittedZ, reflect.DeepEqual(a, z))
	}
	if a[0].Path != paths[0] || a[len(a)-1].Path != paths[maxPycSources-1] {
		t.Errorf("not the first 4,096 in byte order: %s .. %s", a[0].Path, a[len(a)-1].Path)
	}

	rc := New()
	rc.Processes = []ProcessInfo{{ProcessID: 1, OpenedFiles: forward}}
	if err := rc.Finalize(nil); err != nil {
		t.Fatal(err)
	}
	if p := rc.Processes[0]; len(p.PycSources) != maxPycSources || p.PycSourcesOmitted != 1 {
		t.Fatalf("Finalize recorded %d entries, %d omitted", len(p.PycSources), p.PycSourcesOmitted)
	}
	raw, err := json.Marshal(rc.ToV02())
	if err != nil {
		t.Fatal(err)
	}
	back := New()
	if err := back.UnmarshalJSON(raw); err != nil {
		t.Fatalf("the decoder refused the producer's record: %v", err)
	}
	if !reflect.DeepEqual(back.Processes[0].PycSources, rc.Processes[0].PycSources) || back.Processes[0].PycSourcesOmitted != 1 {
		t.Error("the record did not round-trip")
	}
}

func writePycFile(t *testing.T, p string, b []byte) string {
	t.Helper()
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}
