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

//go:build linux

package commandrun

// Linux paths are bytes. The eBPF backend records every path in
// sanitizePath's form, as ptrace does, so a name that is not UTF-8 reaches the
// attestation exactly instead of as the U+FFFD encoding/json writes for each
// invalid byte (tracecheck's paths family scored 16 WRONG_PATH). These run a
// real traced command over such names and read back what was recorded.

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// oddNames are the bytes tracecheck's fam_paths names carry: invalid UTF-8,
// a newline, control bytes, a space and a backslash.
var oddNames = []string{"\xff\xfe\xc3\x28nonutf8", "nl\nname", "\x01\x02ctl", "sp ace", "a\\b"}

func TestEBPFRecordsNonUTF8PathsInSanitizedForm(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	for _, tr := range ioTracers {
		if tr.name != "ebpf" && tr.name != "fanotify" {
			continue
		}
		t.Run(tr.name, func(t *testing.T) {
			tr.setup(t)
			// The workspace itself has an invalid byte and a backslash, so the
			// relative names below resolve against a cwd that needs escaping.
			ws := filepath.Join(t.TempDir(), "ws-\xff\\cwd")
			if err := os.MkdirAll(ws, 0o777); err != nil {
				t.Fatal(err)
			}
			makeChainTraversable(ws)

			// Per name, four relative paths: read, write then rename, and
			// a scratch file written and unlinked.
			args := make([]string, 0, 4+4*len(oddNames))
			args = append(args, "/bin/sh", "-c", `sleep 0.05
while [ $# -gt 0 ]; do
  cat "$1" > /dev/null
  printf built > "$2"
  mv "$2" "$3"
  printf scratch > "$4"
  rm "$4"
  shift 4
done`, "sh")
			type names struct{ in, out, moved, del string }
			all := make([]names, 0, len(oddNames))
			for i, n := range oddNames {
				nm := names{"in-" + n, "out-" + n, "moved-" + n, "del-" + n}
				if err := os.WriteFile(filepath.Join(ws, nm.in), []byte("input "+n), 0o644); err != nil {
					t.Fatalf("name %d: %v", i, err)
				}
				all = append(all, nm)
				args = append(args, nm.in, nm.out, nm.moved, nm.del)
			}

			rc, err := runIOChannelTraced(t, ws, args)
			if err != nil {
				// A runner without CAP_SYS_ADMIN (the merge-queue ring) cannot
				// start fanotify; the sibling matrix tests skip there too.
				var fe *fanotifyUnavailableError
				if errors.As(err, &fe) {
					t.Skipf("fanotify unavailable here: %v", err)
				}
			}
			if err != nil || rc.ExitCode != 0 {
				t.Fatalf("exit %d: %v %s", rc.ExitCode, err, rc.Stderr)
			}
			rec := func(rel string) string { return sanitizePath([]byte(filepath.Join(ws, rel))) }

			opened := map[string]cryptoutil.DigestSet{}
			writes, renames, deletes := map[string]bool{}, map[string]string{}, map[string]bool{}
			for i := range rc.Processes {
				p := &rc.Processes[i]
				for k, v := range p.OpenedFiles {
					opened[k] = v
				}
				if p.FileOps == nil {
					continue
				}
				for _, w := range p.FileOps.Writes {
					writes[w.Path] = true
				}
				for _, r := range p.FileOps.Renames {
					renames[r.OldPath] = r.NewPath
				}
				for _, d := range p.FileOps.Deletes {
					deletes[d.Path] = true
				}
			}
			outputs := rc.TraceOutputs()
			sha := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
			for i, nm := range all {
				n := oddNames[i]
				in := rec(nm.in)
				if d, ok := opened[in]; !ok || d[cryptoutil.DigestValue{Hash: crypto.SHA256}] != sha("input "+n) {
					t.Errorf("%q: read not recorded as %q with its digest (got %v, present %v)", n, in, d, ok)
				}
				if !writes[rec(nm.out)] {
					t.Errorf("%q: write of %q not recorded", n, rec(nm.out))
				}
				if got := renames[rec(nm.out)]; got != rec(nm.moved) {
					t.Errorf("%q: rename of %q recorded as to %q, want %q", n, rec(nm.out), got, rec(nm.moved))
				}
				if !deletes[rec(nm.del)] {
					t.Errorf("%q: unlink of %q not recorded", n, rec(nm.del))
				}
				// The product is found, hashed and proven by inode through the
				// raw name, under the recorded one.
				prod, ok := outputs[rec(nm.moved)]
				if !ok || prod.Digest["sha256"] != sha("built") {
					t.Errorf("%q: product %q = %+v (present %v), want the digest of \"built\"", n, rec(nm.moved), prod, ok)
				}
				for _, u := range rc.productsUnproven {
					if u == rec(nm.moved) {
						t.Errorf("%q: product %q is unproven: its written inode was not found through the raw name", n, u)
					}
				}
			}

			// Nothing recorded is lossy: no string in the signed JSON carries
			// U+FFFD. argv is not a path and is recorded raw (cmd, cmdline,
			// cmdlines, args, argv), so those fields are left out.
			b, err := json.Marshal(rc)
			if err != nil {
				t.Fatal(err)
			}
			var doc any
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatal(err)
			}
			for _, at := range lossyStrings(doc, "") {
				t.Errorf("the attestation carries U+FFFD: %s", at)
			}
			for k := range opened {
				if strings.Contains(k, "\xff") {
					t.Errorf("a raw invalid byte reached a recorded path: %q", k)
				}
			}
		})
	}
}

// argvFields are the JSON keys that carry a command line, which is recorded
// raw: it is not a path.
var argvFields = map[string]bool{"cmd": true, "cmdline": true, "cmdlines": true, "args": true, "argv": true, "uniqueCmdlines": true}

// lossyStrings walks decoded JSON and names every string (map keys too)
// holding U+FFFD, outside argvFields.
func lossyStrings(v any, at string) []string {
	var out []string
	switch x := v.(type) {
	case string:
		if strings.ContainsRune(x, utf8.RuneError) {
			out = append(out, fmt.Sprintf("%s = %q", at, x))
		}
	case []any:
		for i, e := range x {
			out = append(out, lossyStrings(e, fmt.Sprintf("%s[%d]", at, i))...)
		}
	case map[string]any:
		for k, e := range x {
			if argvFields[k] {
				continue
			}
			if strings.ContainsRune(k, utf8.RuneError) {
				out = append(out, fmt.Sprintf("%s key %q", at, k))
			}
			out = append(out, lossyStrings(e, at+"."+k)...)
		}
	}
	return out
}

// A cwd read back from /proc is raw bytes. The resolver joins it with an
// event path the decoder already sanitized, so it must be sanitized before
// the join, and the join must equal the recorded form of the whole raw name.
func TestResolveCwdRelativeSanitizesTheReadlinkedCwd(t *testing.T) {
	w := newWatchedSet(1, 0)
	for _, cwd := range []string{"/tmp/ws-\xff\\cwd", "/tmp/plain"} {
		for _, n := range oddNames {
			ev := &ebpf.OpenatEvent{PID: 999999, Dirfd: atFDCWD, Path: sanitizePath([]byte(n))}
			got := resolveCwdRelative(w, ev, recordedPath(cwd))
			if want := sanitizePath([]byte(filepath.Join(cwd, n))); got != want {
				t.Errorf("cwd %q, name %q: %q, want %q", cwd, n, got, want)
			}
		}
	}
}

// fanotify names files by the raw bytes its readlink returns. Its harvest is
// re-keyed to the recorded form, so the merge joins it with the tracer's
// opens, and HasDigest is asked with the raw name the handler keys by.
func TestFanotifyHarvestIsKeyedByRecordedPath(t *testing.T) {
	raw := "/tmp/" + oddNames[0]
	got := recordedKeys(map[string][32]byte{raw: {1}})
	if _, ok := got[sanitizePath([]byte(raw))]; !ok || len(got) != 1 {
		t.Fatalf("re-keyed %q", got)
	}
	h := holderOf{raw: true}
	if !fanotifyHoldsDigest(h, sanitizePath([]byte(raw))) {
		t.Fatalf("the hasher pool asked fanotify with the recorded name, not the raw one it keys by")
	}
}

type holderOf map[string]bool

func (h holderOf) HasDigest(p string) bool { return h[p] }
