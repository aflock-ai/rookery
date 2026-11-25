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

package nix

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// handmadeSHA256 is sha256 of testdata/handmade.nar.hex decoded, computed by
// three tools that share no code with this package: `xxd -r -p | shasum -a
// 256`, a Python encoder written from the grammar, and the Go code under test.
const handmadeSHA256 = "a4edc4a61142d133fa329190d9c2b722b9e0404c1656dba4009f17f70d209f46"

// handmadeTree builds the tree the hex file describes: a (file "hi"), b
// (executable, empty), link -> a, sub (empty directory).
func handmadeTree(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "out")
	require.NoError(t, os.Mkdir(root, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "a"), []byte("hi"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "b"), nil, 0o755))
	// WriteFile is subject to the umask; the executable bit is the point.
	require.NoError(t, os.Chmod(filepath.Join(root, "b"), 0o755))
	require.NoError(t, os.Symlink("a", filepath.Join(root, "link")))
	require.NoError(t, os.Mkdir(filepath.Join(root, "sub"), 0o755))
	return root
}

// readHex decodes the annotated hex file: '#' to end of line is a comment,
// whitespace is ignored.
func readHex(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var sb strings.Builder
	for _, line := range strings.Split(string(raw), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		sb.WriteString(strings.Join(strings.Fields(line), ""))
	}
	b, err := hex.DecodeString(sb.String())
	require.NoError(t, err)
	return b
}

func TestNARHandDerived(t *testing.T) {
	want := readHex(t, filepath.Join("testdata", "handmade.nar.hex"))
	sum := sha256.Sum256(want)
	require.Equal(t, handmadeSHA256, hex.EncodeToString(sum[:]), "the hand-written stream is not the one documented")

	root := handmadeTree(t)

	var got bytes.Buffer
	require.NoError(t, writeNAR(&got, root, narOptions{}))
	require.Equal(t, hex.EncodeToString(want), hex.EncodeToString(got.Bytes()), "serialization differs from the hand-derived NAR")

	hash, size, err := narHash(root, narOptions{})
	require.NoError(t, err)
	require.Equal(t, handmadeSHA256, hex.EncodeToString(hash))
	require.EqualValues(t, len(want), size)
}

func TestNARRootKinds(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "f")
	require.NoError(t, os.WriteFile(f, []byte("abc"), 0o644))
	var b bytes.Buffer
	require.NoError(t, writeNAR(&b, f, narOptions{}))
	// nix-archive-1 ( type regular contents "abc" ) with 5 bytes of padding on "abc".
	want := nstr("nix-archive-1") + nstr("(") + nstr("type") + nstr("regular") + nstr("contents") + nstr("abc") + nstr(")")
	require.Equal(t, hex.EncodeToString([]byte(want)), hex.EncodeToString(b.Bytes()))

	l := filepath.Join(dir, "l")
	require.NoError(t, os.Symlink("/nix/store/x", l))
	b.Reset()
	require.NoError(t, writeNAR(&b, l, narOptions{}))
	want = nstr("nix-archive-1") + nstr("(") + nstr("type") + nstr("symlink") + nstr("target") + nstr("/nix/store/x") + nstr(")")
	require.Equal(t, hex.EncodeToString([]byte(want)), hex.EncodeToString(b.Bytes()))
}

// nstr is the NAR string encoding, written out independently of nar.go.
func nstr(s string) string {
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], uint64(len(s)))
	pad := (8 - len(s)%8) % 8
	return string(n[:]) + s + strings.Repeat("\x00", pad)
}

func TestNARSensitiveToContentModeAndTarget(t *testing.T) {
	base := func(mut func(root string)) string {
		root := handmadeTree(t)
		mut(root)
		h, _, err := narHash(root, narOptions{})
		require.NoError(t, err)
		return hex.EncodeToString(h)
	}
	same := base(func(string) {})
	require.Equal(t, handmadeSHA256, same)
	for name, mut := range map[string]func(string){
		"one byte of content": func(r string) { require.NoError(t, os.WriteFile(filepath.Join(r, "a"), []byte("hj"), 0o644)) },
		"exec bit set":        func(r string) { require.NoError(t, os.Chmod(filepath.Join(r, "a"), 0o755)) },
		"exec bit cleared":    func(r string) { require.NoError(t, os.Chmod(filepath.Join(r, "b"), 0o644)) },
		"symlink target": func(r string) {
			require.NoError(t, os.Remove(filepath.Join(r, "link")))
			require.NoError(t, os.Symlink("b", filepath.Join(r, "link")))
		},
		"extra entry": func(r string) { require.NoError(t, os.Mkdir(filepath.Join(r, "zz"), 0o755)) },
		"renamed":     func(r string) { require.NoError(t, os.Rename(filepath.Join(r, "sub"), filepath.Join(r, "sua"))) },
	} {
		require.NotEqual(t, same, base(mut), name)
	}
	// Not part of a NAR: group/other bits other than the owner-exec bit do not matter.
	require.Equal(t, same, base(func(r string) { require.NoError(t, os.Chmod(filepath.Join(r, "a"), 0o444)) }))
}

var (
	narOrderCreation1 = []string{"b", "a", "c-1", "_"}
	narOrderCreation2 = []string{"_", "c-1", "a", "b"}
)

func TestNARIgnoresCreationOrder(t *testing.T) {
	mk := func(order []string) string {
		root := filepath.Join(t.TempDir(), "out")
		require.NoError(t, os.Mkdir(root, 0o755))
		for _, n := range order {
			require.NoError(t, os.WriteFile(filepath.Join(root, n), []byte(n), 0o644))
		}
		h, _, err := narHash(root, narOptions{})
		require.NoError(t, err)
		return hex.EncodeToString(h)
	}
	require.Equal(t, mk(narOrderCreation1), mk(narOrderCreation2))
}

// A large file must stream: its hash is checked against the framing computed
// separately, and the test would exhaust memory limits long before 2 GB if the
// implementation buffered, so the size here is modest but crosses many buffers.
func TestNARLargeFileStreams(t *testing.T) {
	const size = 9<<20 + 3 // not a multiple of 8, so the padding path runs
	dir := t.TempDir()
	f := filepath.Join(dir, "big")
	data := bytes.Repeat([]byte("0123456789abcdef"), size/16+1)[:size]
	require.NoError(t, os.WriteFile(f, data, 0o644))

	h := sha256.New()
	_, _ = h.Write([]byte(nstr("nix-archive-1") + nstr("(") + nstr("type") + nstr("regular") + nstr("contents")))
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], size)
	_, _ = h.Write(n[:])
	_, _ = h.Write(data)
	_, _ = h.Write(make([]byte, (8-size%8)%8))
	_, _ = h.Write([]byte(nstr(")")))

	got, total, err := narHash(f, narOptions{})
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(h.Sum(nil)), hex.EncodeToString(got))
	require.EqualValues(t, int64(len(nstr("nix-archive-1")+nstr("(")+nstr("type")+nstr("regular")+nstr("contents")))+8+size+((8-size%8)%8)+int64(len(nstr(")"))), total)
}

func TestNARCaseHack(t *testing.T) {
	// On a case-insensitive store Nix writes "Foo~nix~case~hack~1" for the second of two names
	// that differ only by case and strips the suffix when it dumps the path.
	root := filepath.Join(t.TempDir(), "out")
	require.NoError(t, os.Mkdir(root, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "foo"), []byte("1"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "Foo~nix~case~hack~1"), []byte("2"), 0o644))

	var b bytes.Buffer
	require.NoError(t, writeNAR(&b, root, narOptions{caseHack: true}))
	require.Contains(t, b.String(), nstr("Foo"), "the suffix is stripped from the name")
	require.NotContains(t, b.String(), "~nix~case~hack~")
	// Sorted by the stripped name: "Foo" < "foo".
	require.Less(t, strings.Index(b.String(), nstr("Foo")), strings.Index(b.String(), nstr("foo")))

	// Two entries that strip to one name collide, as in Nix.
	require.NoError(t, os.WriteFile(filepath.Join(root, "foo~nix~case~hack~2"), []byte("3"), 0o644))
	require.Error(t, writeNAR(&bytes.Buffer{}, root, narOptions{caseHack: true}))

	// Off, the names stay as they are.
	b.Reset()
	require.NoError(t, writeNAR(&b, root, narOptions{}))
	require.Contains(t, b.String(), "~nix~case~hack~1")
}

func TestHashPathsParallelKeepsOrderAndRecordsErrors(t *testing.T) {
	store := t.TempDir()
	var paths []string
	for i := 0; i < 40; i++ {
		p := filepath.Join(store, strings.Repeat("a", 32)+"-p"+string(rune('a'+i%26))+string(rune('a'+i/26)))
		require.NoError(t, os.WriteFile(p, []byte(p), 0o644))
		paths = append(paths, p)
	}
	paths = append(paths, filepath.Join(store, "gone"))

	res := hashPaths(paths, narOptions{}, 6)
	require.Len(t, res, len(paths))
	for i, p := range paths[:40] {
		require.Equal(t, p, res[i].Path)
		require.NoError(t, res[i].Err)
		single, _, err := narHash(p, narOptions{})
		require.NoError(t, err)
		require.Equal(t, hex.EncodeToString(single), res[i].Hash)
	}
	require.Error(t, res[40].Err)
	require.Empty(t, res[40].Hash)
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func TestHashPathsHexShape(t *testing.T) {
	f := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(f, []byte("x"), 0o644))
	res := hashPaths([]string{f}, narOptions{}, 0)
	require.Regexp(t, hex64, res[0].Hash)
}

// On a case-insensitive filesystem (APFS) "b" and "B" are
// one name, so a test that makes both fails there.
func TestNARTestNamesDoNotCollideOnCaseInsensitiveFilesystems(t *testing.T) {
	for _, names := range [][]string{narOrderCreation1, narOrderCreation2} {
		seen := map[string]string{}
		for _, n := range names {
			if prev, dup := seen[strings.ToLower(n)]; dup {
				t.Errorf("%q and %q are the same file on a case-insensitive filesystem", prev, n)
			}
			seen[strings.ToLower(n)] = n
		}
	}
}
