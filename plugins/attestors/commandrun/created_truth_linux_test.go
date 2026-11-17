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
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// createdTruthScript makes one open of each kind under dir with /bin/sh,
// whose redirections are plain open(2)s: `<>` is O_RDWR|O_CREAT, `>` is
// O_WRONLY|O_CREAT|O_TRUNC, and `>` under set -C is O_WRONLY|O_CREAT|O_EXCL
// (dash and bash both). The files named "existing-*" and "target" are made
// by the test before the run.
const createdTruthScript = `set -e
d=%[1]s
: <> $d/new-rdwr-creat
: <> $d/existing-rdwr-creat
set -C; : > $d/new-excl; set +C
: > $d/existing-trunc
printf 'x' > $d/staged
mv $d/staged $d/target
: <> $d/target
exec 3<> $d/reopen; printf 'x' >&3; exec 3>&-
exec 4<> $d/reopen; exec 4>&-
`

// createdTruth is the kernel's answer for the one open the script makes of
// each path: FMODE_CREATED is set exactly when the open made the inode.
var createdTruth = map[string]bool{
	"new-rdwr-creat":      true,  // O_CREAT on a new path
	"existing-rdwr-creat": false, // O_CREAT on an existing file is not creation
	"new-excl":            true,  // O_CREAT|O_EXCL
	"existing-trunc":      false, // O_TRUNC empties a file it did not create
	"staged":              true,  // the file rename-over then moves
	"target":              false, // after rename-over, the name leads to an inode an earlier open made
}

// reopenedTruth is the kernel's answer for each open of "reopen", in order:
// the first creates it, the second (the same shell, O_RDWR|O_CREAT again)
// finds it existing. Go's build cache opens an entry it just wrote this way.
var reopenedTruth = []bool{true, false}

// generationBegunBy is, per path at the end of the run, whether the shell
// created the generation the name leads to: its write spans of that
// generation say created exactly then.
var generationBegunBy = map[string]bool{
	"new-rdwr-creat": true, "existing-rdwr-creat": false, "new-excl": true, "existing-trunc": false,
	"target": true, // staged's inode, which the shell created, renamed over
	"reopen": true,
}

func createdTruthFixture(t *testing.T) string {
	t.Helper()
	dir := traversableTempDir(t)
	_ = os.Chmod(dir, 0o777) //nolint:gosec // the tracee may run as SUDO_UID
	for _, f := range []string{"existing-rdwr-creat", "existing-trunc", "target"} {
		p := filepath.Join(dir, f)
		if err := os.WriteFile(p, []byte("before the run\n"), 0o666); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
			t.Fatal(err)
		}
		_ = os.Chmod(p, 0o666) //nolint:gosec // umask
	}
	return dir
}

// Rule 1 of #18055 (a read of a file the reader itself created) stands on the
// created flag: a false "created" is a false clean. Every open the eBPF tracer
// records of these paths carries the kernel's FMODE_CREATED, and an unhashed
// open carries it into the trace only where it is true, with the file's
// identity.
func TestEBPFCreatedMatchesTheKernel(t *testing.T) {
	requireEBPFAndFanotify(t)
	dir := createdTruthFixture(t)
	rc := runUnderEBPFRun(t, []string{"/bin/sh", "-c", fmt.Sprintf(createdTruthScript, dir)})
	if rc.ExitCode != 0 {
		t.Fatalf("exit %d: %s", rc.ExitCode, rc.Stderr)
	}
	seen := map[string]bool{}
	seenReopenEntry := false
	ids := map[fileID]string{}
	for name := range generationBegunBy {
		id := idOf(t, filepath.Join(dir, name))
		ids[fileID{dev: id.dev, ino: id.ino}] = name
	}
	spansSeen := map[string]bool{}
	for _, p := range rc.Processes {
		for id, s := range p.writeSpans {
			name, ok := ids[fileID{dev: id.dev, ino: id.ino}]
			if !ok {
				continue
			}
			spansSeen[name] = true
			if s.created != generationBegunBy[name] {
				t.Errorf("pid %d: write span of %s (gen %d) created=%v, the kernel says %v", p.ProcessID, name, id.gen, s.created, generationBegunBy[name])
			}
		}
		for path, opens := range p.openOrder {
			if filepath.Dir(path) != dir {
				continue
			}
			if filepath.Base(path) == "reopen" {
				seen["reopen"] = true
				ordered := slices.SortedFunc(slices.Values(opens), func(a, b openOrder) int { return cmp.Compare(a.ts, b.ts) })
				if len(ordered) != len(reopenedTruth) {
					t.Errorf("pid %d %s: %d opens recorded, the script makes %d", p.ProcessID, path, len(ordered), len(reopenedTruth))
					continue
				}
				for i, o := range ordered {
					if o.created != reopenedTruth[i] {
						t.Errorf("pid %d %s open %d: created=%v, the kernel says %v", p.ProcessID, path, i, o.created, reopenedTruth[i])
					}
				}
				continue
			}
			want, known := createdTruth[filepath.Base(path)]
			if !known {
				t.Fatalf("unexpected open of %s", path)
			}
			for _, o := range opens {
				seen[filepath.Base(path)] = true
				if o.created != want {
					t.Errorf("pid %d %s: created=%v, the kernel says %v", p.ProcessID, path, o.created, want)
				}
			}
		}
		for _, u := range p.UnhashedOpens {
			if filepath.Dir(u.Path) != dir {
				continue
			}
			if filepath.Base(u.Path) == "reopen" {
				// Both opens are one entry; the generation began with the
				// earliest, which created it.
				seenReopenEntry = true
				if !u.Created {
					t.Errorf("pid %d: the entry for %s, whose earliest open created it, lost created", p.ProcessID, u.Path)
				}
			} else if u.Created && !createdTruth[filepath.Base(u.Path)] {
				t.Errorf("pid %d: unhashed open of %s carries created, which no open of it was", p.ProcessID, u.Path)
			}
			if u.Created {
				if id := idOf(t, u.Path); id.dev != u.Dev || id.ino != u.Ino {
					t.Errorf("pid %d: %s carries dev %d ino %d, the file is dev %d ino %d", p.ProcessID, u.Path, u.Dev, u.Ino, id.dev, id.ino)
				}
			}
		}
	}
	for name := range createdTruth {
		if !seen[name] {
			t.Errorf("the trace recorded no open of %s, so its created flag went unchecked", name)
		}
	}
	if !seen["reopen"] {
		t.Error("the trace recorded no open of reopen, so its created flags went unchecked")
	}
	if !seenReopenEntry {
		// Hashed (fanotify promoted it): there is no entry to lose created.
		t.Log("reopen left no unhashed entry; the join is covered by TestUnhashedOpenJoinKeepsCreatedOnlyForOneCreatedFile")
	}
	for name := range generationBegunBy {
		if !spansSeen[name] {
			t.Errorf("no write span of %s, so the span's created flag went unchecked", name)
		}
	}
}

// ptrace records no created flag and no identity on an unhashed open: rule 1
// never applies to its traces.
func TestPtraceUnhashedOpensClaimNoCreation(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "ptrace")
	dir := createdTruthFixture(t)
	rc := runTracedAttack(t, []string{"/bin/sh", "-c", fmt.Sprintf(createdTruthScript, dir)})
	for _, p := range rc.Processes {
		for _, u := range p.UnhashedOpens {
			if u.Created || u.Dev != 0 || u.Ino != 0 {
				t.Errorf("pid %d: ptrace unhashed open of %s claims created=%v dev=%d ino=%d", p.ProcessID, u.Path, u.Created, u.Dev, u.Ino)
			}
		}
	}
}

// One entry stands for every open of its path by a process: it keeps
// created only while every one of them created the same file, its identity
// only while every one reached the same generation, and the earliest time.
func TestUnhashedOpenJoinKeepsCreatedOnlyForOneCreatedFile(t *testing.T) {
	for _, c := range []struct {
		name    string
		dev     uint64
		ino     uint64
		gen     uint32
		created bool
		ns      uint64
		want    UnhashedOpen
	}{
		{"same file, created again", 5, 9, 3, true, 200, UnhashedOpen{Dev: 5, Ino: 9, Gen: 3, Created: true, OpenNs: 100}},
		// A later open of the generation the earliest open made: it began
		// on nothing, so the entry stays created (Go's cache reopening an
		// entry it just wrote; #18055 rule 3, the 60 opens that lost it).
		{"same file, found existing later", 5, 9, 3, false, 200, UnhashedOpen{Dev: 5, Ino: 9, Gen: 3, Created: true, OpenNs: 100}},
		{"an earlier open that did not create it", 5, 9, 3, false, 50, UnhashedOpen{Dev: 5, Ino: 9, Gen: 3, OpenNs: 50}},
		{"an earlier open that created it", 5, 9, 3, true, 50, UnhashedOpen{Dev: 5, Ino: 9, Gen: 3, Created: true, OpenNs: 50}},
		{"found existing at the same time", 5, 9, 3, false, 100, UnhashedOpen{Dev: 5, Ino: 9, Gen: 3, OpenNs: 100}},
		{"another inode", 5, 10, 3, true, 200, UnhashedOpen{OpenNs: 100}},
		{"another device", 6, 9, 3, true, 200, UnhashedOpen{OpenNs: 100}},
		{"another generation of the number", 5, 9, 4, true, 200, UnhashedOpen{OpenNs: 100}},
		{"an open of unknown time", 5, 9, 3, false, 0, UnhashedOpen{Dev: 5, Ino: 9, Gen: 3, OpenNs: 100}},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := UnhashedOpen{Dev: 5, Ino: 9, Gen: 3, Created: true, OpenNs: 100}
			u.joinOpen(c.dev, c.ino, c.gen, c.created, c.ns)
			u.fold = openFold{}
			if u != c.want {
				t.Errorf("got %+v, want %+v", u, c.want)
			}
		})
	}
	// With no generation a reused inode number would match: created holds
	// only while every open created the file.
	nogen := UnhashedOpen{Dev: 5, Ino: 9, Created: true, OpenNs: 100}
	nogen.joinOpen(5, 9, 0, false, 200)
	if nogen.Created {
		t.Errorf("generation 0: a later open that found the file existing kept created: %+v", nogen)
	}
	unknown := UnhashedOpen{}
	unknown.joinOpen(5, 9, 3, true, 7)
	if unknown.Created || unknown.Ino != 0 {
		t.Errorf("an entry with no identity gained one: %+v", unknown)
	}
}

// The join is order-free: every order of the same opens gives one entry.
// With any open's time unknown the order of the opens is unknown too, so
// created holds only while every open created the file (Codex on #19583:
// (false, ?), (false, 100), (true, 50) came out created in that order and
// not created with the unknown-time open last).
func TestUnhashedOpenJoinIsTheSameInEveryOrder(t *testing.T) {
	type open struct {
		created bool
		ns      uint64
	}
	for _, c := range []struct {
		name  string
		opens []open
		want  bool
	}{
		{"an open of unknown time", []open{{false, 0}, {false, 100}, {true, 50}}, false},
		{"every open created it, one of unknown time", []open{{true, 0}, {true, 100}, {true, 50}}, true},
		{"the earliest created it", []open{{false, 200}, {false, 100}, {true, 50}}, true},
		{"the earliest found it", []open{{true, 200}, {true, 100}, {false, 50}}, false},
		{"two earliest, one found it", []open{{true, 50}, {true, 100}, {false, 50}}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, order := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
				first := c.opens[order[0]]
				u := UnhashedOpen{Dev: 5, Ino: 9, Gen: 3, Created: first.created, OpenNs: first.ns}
				for _, i := range order[1:] {
					u.joinOpen(5, 9, 3, c.opens[i].created, c.opens[i].ns)
				}
				if u.Created != c.want || u.OpenNs != 50 {
					t.Errorf("order %v: created=%v openNs=%d, want created=%v", order, u.Created, u.OpenNs, c.want)
				}
			}
		})
	}
}
