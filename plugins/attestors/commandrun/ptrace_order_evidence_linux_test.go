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
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The ptrace backend records the order and identity of opens (ReadEvent,
// FileWrite.Seq/Replaces/Dev/Ino, DirCreate) so a judge can tell a read of
// bytes a toolchain wrote from a read of bytes that were there first. Each
// test here traces a real shell command and reads the fields back.

// traceScript runs script under sh in dir with the ptrace backend.
func traceScript(t *testing.T, dir, script string) *CommandRun {
	t.Helper()
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	rc, err := runAutoTraced(t, dir, []string{"/bin/sh", "-c", script})
	if err != nil {
		t.Fatalf("traced run of %q: %v", script, err)
	}
	return rc
}

// openWrites are the open-time write records of path (those with a Seq).
func openWrites(rc *CommandRun, path string) []FileWrite {
	var out []FileWrite
	for i := range rc.Processes {
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, w := range fo.Writes {
				if w.Path == path && w.Seq != 0 {
					out = append(out, w)
				}
			}
		}
	}
	return out
}

// readEventsOf are every read event of path, in process order.
func readEventsOf(rc *CommandRun, path string) []ReadEvent {
	var out []ReadEvent
	for i := range rc.Processes {
		for _, e := range rc.Processes[i].ReadEvents {
			if e.Path == path {
				out = append(out, e)
			}
		}
	}
	return out
}

func dirCreatesOf(rc *CommandRun, path string) []DirCreate {
	var out []DirCreate
	for i := range rc.Processes {
		for _, d := range rc.Processes[i].DirCreates {
			if d.Path == path {
				out = append(out, d)
			}
		}
	}
	return out
}

// Replaces is true for an open that emptied the file and for nothing else.
func TestPtraceWriteReplacesOnlyWhenTheOpenEmptiedTheFile(t *testing.T) {
	for _, tc := range []struct {
		name string
		pre  *string // content the file has before the trace; nil: absent
		sh   string  // the command, $F is the file
		want bool
		// reads: the open also reads the old content, so it is a ReadEvent.
		wantRead bool
	}{
		{name: "O_TRUNC", sh: `echo a > "$F"`, want: true},
		{name: "O_CREAT|O_EXCL on a new file", sh: `set -C; echo a > "$F"`, want: true},
		{name: "O_APPEND|O_CREAT on an existing file", pre: strPtr("old-bytes"), sh: `echo a >> "$F"`, want: false},
		{name: "O_RDWR|O_CREAT on an existing empty file", pre: strPtr(""), sh: `: <> "$F"`, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := realDir(t)
			f := filepath.Join(dir, "out.bin")
			if tc.pre != nil {
				if err := os.WriteFile(f, []byte(*tc.pre), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("F", f)
			rc := traceScript(t, dir, tc.sh)
			ws := openWrites(rc, f)
			if len(ws) != 1 {
				t.Fatalf("open-time write records of %s: %d, want 1: %+v", f, len(ws), ws)
			}
			if ws[0].Replaces != tc.want {
				t.Errorf("Replaces = %v, want %v (%+v)", ws[0].Replaces, tc.want, ws[0])
			}
			if ws[0].Dev == 0 || ws[0].Ino == 0 {
				t.Errorf("write record carries no dev/ino: %+v", ws[0])
			}
			if got := readEventsOf(rc, f); len(got) != 0 {
				t.Errorf("an open with nothing before it to read left read events: %+v", got)
			}
		})
	}
}

func strPtr(s string) *string { return &s }

// A write then a read of one path: the write's Seq is lower. Two opens in one
// process are two events, and the inode the read sees is the one written.
func TestPtraceReadEventsAreOrderedAndNotCollapsed(t *testing.T) {
	dir := realDir(t)
	f := filepath.Join(dir, "gen.txt")
	t.Setenv("F", f)
	rc := traceScript(t, dir, `echo a > "$F"; cat "$F" "$F"`)
	ws := openWrites(rc, f)
	rs := readEventsOf(rc, f)
	if len(ws) != 1 || len(rs) != 2 {
		t.Fatalf("writes %+v reads %+v: want 1 write and 2 read events (one per open, not collapsed)", ws, rs)
	}
	for _, r := range rs {
		if r.Seq <= ws[0].Seq {
			t.Errorf("read seq %d is not after the write's %d", r.Seq, ws[0].Seq)
		}
		if r.Dev != ws[0].Dev || r.Ino != ws[0].Ino {
			t.Errorf("read of the written file has dev/ino %d/%d, the write %d/%d", r.Dev, r.Ino, ws[0].Dev, ws[0].Ino)
		}
	}
	if rs[0].Seq == rs[1].Seq {
		t.Errorf("two opens share seq %d", rs[0].Seq)
	}
}

// A file renamed over the written name is another inode: the read's dev+ino
// differ from the write's even though the path is the same.
func TestPtraceReadAfterRenameSwapHasAnotherInode(t *testing.T) {
	dir := realDir(t)
	p, q := filepath.Join(dir, "P"), filepath.Join(dir, "Q")
	t.Setenv("P", p)
	t.Setenv("Q", q)
	rc := traceScript(t, dir, `echo official > "$P"; echo planted > "$Q"; mv "$Q" "$P"; cat "$P"`)
	ws, rs := openWrites(rc, p), readEventsOf(rc, p)
	if len(ws) != 1 || len(rs) != 1 {
		t.Fatalf("writes %+v reads %+v", ws, rs)
	}
	if rs[0].Ino == 0 || ws[0].Ino == 0 {
		t.Fatalf("no inode recorded: write %+v read %+v", ws[0], rs[0])
	}
	if rs[0].Dev == ws[0].Dev && rs[0].Ino == ws[0].Ino {
		t.Errorf("the read after the rename carries the written inode %d: it would pass for the official bytes", ws[0].Ino)
	}
}

// Dir comes from the pinned descriptor's mode, and a mkdir is recorded, with
// no identity, at an earlier Seq than a later open of the directory.
//
// The directory is opened by the shell's own redirection, never by cat: GNU
// cat opens a directory and fails at the read, but uutils cat (Ubuntu 26.04's
// /usr/bin/cat) stats the name and refuses a directory before any open, so
// there is no open for any tracer to record (kernel matrix ubuntu2604-amd64,
// run 43231114290). `: < "$D"` is an open(O_RDONLY) of the directory under
// every sh, and it succeeds.
func TestPtraceDirectoryOpensAndMkdirEvidence(t *testing.T) {
	dir := realDir(t)
	d, reg := filepath.Join(dir, "shard"), filepath.Join(dir, "00")
	t.Setenv("D", d)
	t.Setenv("R", reg)
	rc := traceScript(t, dir, `mkdir "$D"; mkdir "$D" 2>/dev/null; : < "$D"; echo x > "$R"; cat "$R"`)

	dcs := dirCreatesOf(rc, d)
	if len(dcs) != 1 {
		t.Fatalf("DirCreate records of %s: %+v, want exactly one (the second mkdir failed)", d, dcs)
	}
	// A stat of the name after mkdir cannot prove which directory mkdir made
	// (TestPtraceMkdirRecordsNoIdentityItCannotProve), so none is recorded.
	if dcs[0].Dev != 0 || dcs[0].Ino != 0 {
		t.Errorf("DirCreate dev/ino %d/%d, want none: the tracer cannot prove the directory mkdir made", dcs[0].Dev, dcs[0].Ino)
	}
	drs := readEventsOf(rc, d)
	if len(drs) != 1 || !drs[0].Dir {
		t.Fatalf("open of the directory: %+v, want one event with Dir", drs)
	}
	if dcs[0].Seq == 0 || dcs[0].Seq >= drs[0].Seq {
		t.Errorf("mkdir seq %d is not before the open's %d", dcs[0].Seq, drs[0].Seq)
	}
	rrs := readEventsOf(rc, reg)
	if len(rrs) != 1 || rrs[0].Dir {
		t.Errorf("open of a regular file named 00: %+v, want one event with Dir false", rrs)
	}
}

// Codex on #19272 at 8f82bee723d: a stat of the name after mkdir returns names
// whatever is at the name then. A process outside the trace can rename a
// pre-existing directory over the new one in between, and the record would
// carry the replacement's inode as the directory mkdir made. ptrace has no
// proof of the created object, so a DirCreate carries no identity, whatever
// races with it.
func TestPtraceMkdirRecordsNoIdentityItCannotProve(t *testing.T) {
	dir := realDir(t)
	d, pre := filepath.Join(dir, "shard"), filepath.Join(dir, "pre")
	t.Setenv("D", d)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { // untraced: renames a pre-existing directory over the name, again and again
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			// Once the traced mkdir has made the name, rename another
			// directory over it, as fast as possible.
			if _, err := os.Lstat(d); err == nil {
				_ = os.Mkdir(pre, 0o755)
				_ = os.Rename(pre, d)
			}
			runtime.Gosched()
		}
	}()
	rc := traceScript(t, dir, `for i in $(seq 1 50); do rm -rf "$D"; mkdir "$D" 2>/dev/null; done; true`)
	close(stop)
	<-done
	dcs := dirCreatesOf(rc, d)
	if len(dcs) == 0 {
		t.Fatal("no mkdir of the name succeeded under the race: the test proves nothing")
	}
	for _, dc := range dcs {
		if dc.Dev != 0 || dc.Ino != 0 {
			t.Errorf("DirCreate seq %d carries dev/ino %d/%d: the name may have led to a renamed-in directory", dc.Seq, dc.Dev, dc.Ino)
		}
	}
}

// recordOpenWrite keeps one record per path and file, and it is the earliest
// replacing open's, so a non-replacing open first cannot hide the replacing one.
func TestRecordOpenWriteKeepsTheEarliestReplacingOpen(t *testing.T) {
	id := fileID{dev: 7, ino: 9}
	for _, tc := range []struct {
		name  string
		opens []struct {
			seq      uint64
			replaces bool
		}
		wantSeq      uint64
		wantReplaces bool
	}{
		{"replacing after non-replacing", []struct {
			seq      uint64
			replaces bool
		}{{5, false}, {9, true}}, 9, true},
		{"second replacing open does not move the first", []struct {
			seq      uint64
			replaces bool
		}{{5, false}, {9, true}, {12, true}}, 9, true},
		{"non-replacing after replacing", []struct {
			seq      uint64
			replaces bool
		}{{3, true}, {7, false}}, 3, true},
		{"never replacing keeps the first", []struct {
			seq      uint64
			replaces bool
		}{{4, false}, {6, false}}, 4, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fo := &FileActivity{}
			for _, o := range tc.opens {
				recordOpenWrite(fo, "/p", id, o.seq, o.replaces)
			}
			if len(fo.Writes) != 1 {
				t.Fatalf("%d records, want 1: %+v", len(fo.Writes), fo.Writes)
			}
			if w := fo.Writes[0]; w.Seq != tc.wantSeq || w.Replaces != tc.wantReplaces {
				t.Errorf("record = seq %d replaces %v, want %d %v", w.Seq, w.Replaces, tc.wantSeq, tc.wantReplaces)
			}
		})
	}
}
