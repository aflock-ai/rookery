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
	"fmt"
	"os"
	"path/filepath"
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
	for _, p := range rc.Processes {
		for path, opens := range p.openOrder {
			if filepath.Dir(path) != dir {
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
			if u.Created && !createdTruth[filepath.Base(u.Path)] {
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
		{"same file, found existing", 5, 9, 3, false, 200, UnhashedOpen{Dev: 5, Ino: 9, Gen: 3, OpenNs: 100}},
		{"an earlier open", 5, 9, 3, false, 50, UnhashedOpen{Dev: 5, Ino: 9, Gen: 3, OpenNs: 50}},
		{"another inode", 5, 10, 3, true, 200, UnhashedOpen{OpenNs: 100}},
		{"another device", 6, 9, 3, true, 200, UnhashedOpen{OpenNs: 100}},
		{"another generation of the number", 5, 9, 4, true, 200, UnhashedOpen{OpenNs: 100}},
		{"an open of unknown time", 5, 9, 3, false, 0, UnhashedOpen{Dev: 5, Ino: 9, Gen: 3, OpenNs: 100}},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := UnhashedOpen{Dev: 5, Ino: 9, Gen: 3, Created: true, OpenNs: 100}
			u.joinOpen(c.dev, c.ino, c.gen, c.created, c.ns)
			if u != c.want {
				t.Errorf("got %+v, want %+v", u, c.want)
			}
		})
	}
	unknown := UnhashedOpen{}
	unknown.joinOpen(5, 9, 3, true, 7)
	if unknown.Created || unknown.Ino != 0 {
		t.Errorf("an entry with no identity gained one: %+v", unknown)
	}
}
