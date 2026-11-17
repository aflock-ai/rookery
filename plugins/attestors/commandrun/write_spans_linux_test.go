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

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// writeSpansTruthScript, run by /bin/sh under dir:
//   - "kept" is written by one process and rewritten by a later one;
//   - "again" is written, deleted, and made again under the same name;
//   - "gone" is written and deleted, then new files are made until one takes
//     its inode number (up to 64 tries), whose name and number go to "reuse".
//
// Each write is its own sh -c, so each is its own process record.
const writeSpansTruthScript = `set -e
d=%[1]s
sh -c "printf one > $d/kept"
sh -c "printf two > $d/kept"
sh -c "printf old > $d/again"
rm $d/again
sh -c "printf new > $d/again"
sh -c "printf x > $d/gone"
i=$(stat -c %%i $d/gone)
rm $d/gone
n=0
while [ $n -lt 64 ]; do
  sh -c "printf y > $d/r$n"
  if [ "$(stat -c %%i $d/r$n)" = "$i" ]; then echo "r$n $i" > $d/reuse; break; fi
  n=$((n+1))
done
`

// spansOf is every process's write spans of files on dev with an inode in
// inos, by inode, in process-record order.
func spansOf(rc *CommandRun, id fileID) []writeSpan {
	var out []writeSpan
	for i := range rc.Processes {
		for f, s := range rc.Processes[i].writeSpans {
			if f.dev == id.dev && f.ino == id.ino && (id.gen == 0 || f.gen == id.gen) {
				out = append(out, s)
			}
		}
	}
	return out
}

// Rule 2 of #18055 orders a read against every write of the generation it
// reached, so a write span must name the generation the kernel wrote, a
// reused inode number must read as another file, and the spans of two
// writers must order as they ran.
func TestEBPFWriteSpansNameEachGenerationInOrder(t *testing.T) {
	requireEBPFAndFanotify(t)
	dir := traversableTempDir(t)
	_ = os.Chmod(dir, 0o777) //nolint:gosec // the tracee may run as SUDO_UID
	rc := runUnderEBPFRun(t, []string{"/bin/sh", "-c", fmt.Sprintf(writeSpansTruthScript, dir)})
	if rc.ExitCode != 0 {
		t.Fatalf("exit %d: %s", rc.ExitCode, rc.Stderr)
	}
	if !rc.writeSpansComplete {
		t.Fatalf("the run did not see every write channel (missing %v): no span is complete", rc.writeHooksMissing)
	}
	truth := func(name string) fileID {
		t.Helper()
		id := idOf(t, filepath.Join(dir, name))
		if _, err := inodeGeneration(filepath.Join(dir, name)); errors.Is(err, errNoGeneration) {
			t.Skipf("%s keeps no inode generation; the reuse case needs one", dir)
		}
		return id
	}

	// Two writers of one generation, in the order they ran.
	kept := spansOf(rc, truth("kept"))
	if len(kept) != 2 {
		t.Fatalf("kept: want a span per writer, got %+v", kept)
	}
	a, b := kept[0], kept[1]
	if a.first > b.first {
		a, b = b, a
	}
	if a.first == 0 || a.last >= b.first {
		t.Errorf("kept: the first writer's span %+v does not end before the second's %+v", a, b)
	}

	// Deleted and made again: the file there now is the second, and the
	// spans name at least one other file under the name.
	again := truth("again")
	if got := spansOf(rc, again); len(got) != 1 {
		t.Errorf("again: the surviving generation %+v has spans %+v, want exactly its writer's", again, got)
	}

	// A reused inode number is another generation.
	raw, err := os.ReadFile(filepath.Join(dir, "reuse"))
	if err != nil {
		t.Skipf("no inode number was reused in 64 tries on %s", dir)
	}
	f := strings.Fields(string(raw))
	reused := truth(f[0])
	if n, _ := strconv.ParseUint(f[1], 10, 64); n != reused.ino {
		t.Fatalf("reuse file says %s, %s is inode %d", f[1], f[0], reused.ino)
	}
	all := spansOf(rc, fileID{dev: reused.dev, ino: reused.ino})
	now := spansOf(rc, reused)
	if len(all) != 2 || len(now) != 1 {
		t.Errorf("inode %d held two files: spans by number %+v, of the generation there now %+v", reused.ino, all, now)
	}
}

// The wire form carries times from the trace's origin and names its columns;
// with any write channel unseen it carries no spans at all.
func TestV02WriteSpansFromTheOriginOnlyWhenComplete(t *testing.T) {
	p := ProcessInfo{}
	p.noteWriteSpan(fileID{dev: 1, ino: 2, gen: 3}, 1_000_500, false)
	p.noteWriteSpan(fileID{dev: 1, ino: 2, gen: 3}, 1_000_100, false)
	p.noteWriteSpan(fileID{dev: 1, ino: 2, gen: 3}, 1_000_900, true)
	p.noteWriteSpan(fileID{dev: 1, ino: 0, gen: 3}, 1_000_900, false)
	p.noteWriteSpanCreated(fileID{dev: 1, ino: 4, gen: 5}, 1_000_200, false, true)
	p.noteWriteSpan(fileID{dev: 1, ino: 4, gen: 5}, 1_000_300, false)
	got := v02WriteSpans(&p, 1_000_000, true)
	want := []V02WriteSpan{{Dev: 1, Ino: 2, Gen: 3, FirstNs: 100, LastNs: 900, Mapped: true},
		{Dev: 1, Ino: 4, Gen: 5, FirstNs: 200, LastNs: 300, Created: true}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if s := v02WriteSpans(&p, 1_000_000, false); s != nil {
		t.Errorf("an incomplete run carried spans %+v", s)
	}
	for _, raw := range []string{`[1,2,3,4,5,0,0]`, `[1,2,3,4,5,1,0]`, `[1,2,3,4,5,0,1]`} {
		var s V02WriteSpan
		if err := s.UnmarshalJSON([]byte(raw)); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
		if b, _ := s.MarshalJSON(); string(b) != raw {
			t.Errorf("%s round-trips as %s", raw, b)
		}
	}
	var legacy V02WriteSpan
	if err := legacy.UnmarshalJSON([]byte(`[1,2,3,4,5,1]`)); err != nil || legacy.Created || !legacy.Mapped {
		t.Errorf("a six-column span (before the created column) decoded as %+v, %v", legacy, err)
	}
	for _, raw := range []string{`[1,2,3,4,5]`, `[1,2,3,4,5,0,0,0]`, `[1,2,3,4,5,2,0]`, `[1,2,3,4,5,0,2]`, `[1,2,4294967296,4,5,0,0]`, `[1,2,3,4,"5",0,0]`, `[1,2,3,-4,5,0,0]`} {
		var s V02WriteSpan
		if s.UnmarshalJSON([]byte(raw)) == nil {
			t.Errorf("%s decoded", raw)
		}
	}
}
