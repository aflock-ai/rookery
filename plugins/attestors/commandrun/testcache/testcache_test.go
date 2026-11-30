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

//go:build !windows

package testcache

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/readset"
)

func spec(dir string) Spec {
	return Spec{Step: "unit", Argv: []string{"go", "test"}, Platform: "linux/amd64", Base: dir,
		Env: map[string]string{"TZ": "UTC"}, Tool: map[string]string{"go": "go1.25"}}
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// fixture is a tree and the read set of a run over it: one file read, one path
// probed and absent, one directory listed.
func fixture(t *testing.T) (string, readset.ReadSet) {
	t.Helper()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "src/a.go"), "package a")
	write(t, filepath.Join(dir, "src/a_test.go"), "package a")
	rs := readset.Build(readset.RecorderSeccompNotify, readset.TrustCacheKey, []readset.Observation{
		{Kind: "open", Syscall: "openat", Path: filepath.Join(dir, "src/a.go")},
		{Kind: "stat", Syscall: "statx", Path: filepath.Join(dir, "src/missing_test.go")},
		{Kind: "list", Syscall: "getdents64", Path: filepath.Join(dir, "src")},
	}, nil)
	return dir, rs
}

func TestPreKeyIsStableAndCoversEveryDeclaredField(t *testing.T) {
	s := spec("/x")
	a, err := s.PreKey()
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := s.PreKey(); a != b {
		t.Fatal("pre-key is not deterministic")
	}
	for name, mut := range map[string]func(*Spec){
		"step":     func(s *Spec) { s.Step = "other" },
		"argv":     func(s *Spec) { s.Argv = []string{"go", "test", "-count=1"} },
		"platform": func(s *Spec) { s.Platform = "linux/arm64" },
		"env":      func(s *Spec) { s.Env = map[string]string{"TZ": "PST"} },
		"tool":     func(s *Spec) { s.Tool = map[string]string{"go": "go1.26"} },
	} {
		m := spec("/x")
		mut(&m)
		if b, _ := m.PreKey(); b == a {
			t.Errorf("changing %s did not change the pre-key", name)
		}
	}
	if _, err := (Spec{Step: "s", Argv: []string{"a"}, Platform: "p", Env: map[string]string{"bad name": "1"}}).PreKey(); err == nil {
		t.Error("a non-ASCII-safe env name was accepted")
	}
}

func TestCanonIsRFC8785ForOurShapes(t *testing.T) {
	got := string(canon(map[string]any{"b": []any{"x\"y", 1}, "a": "\u0001\n"}))
	if want := `{"a":"\u0001\n","b":["x\"y",1]}`; got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

// The mutation arm: every change to a traced input must miss.
func TestVerifyMissesEveryTracedInputMutation(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string){
		"read file content":             func(t *testing.T, d string) { write(t, filepath.Join(d, "src/a.go"), "package b") },
		"read file deleted":             func(t *testing.T, d string) { _ = os.Remove(filepath.Join(d, "src/a.go")) },
		"file appears at probed path":   func(t *testing.T, d string) { write(t, filepath.Join(d, "src/missing_test.go"), "x") },
		"entry added to listed dir":     func(t *testing.T, d string) { write(t, filepath.Join(d, "src/new_test.go"), "x") },
		"entry removed from listed dir": func(t *testing.T, d string) { _ = os.Remove(filepath.Join(d, "src/a_test.go")) },
		"entry type changes": func(t *testing.T, d string) {
			_ = os.Remove(filepath.Join(d, "src/a_test.go"))
			_ = os.Mkdir(filepath.Join(d, "src/a_test.go"), 0o750)
		},
		"probed path becomes dir":     func(t *testing.T, d string) { _ = os.Mkdir(filepath.Join(d, "src/missing_test.go"), 0o750) },
		"probed path becomes symlink": func(t *testing.T, d string) { _ = os.Symlink("a.go", filepath.Join(d, "src/missing_test.go")) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			dir, rs := fixture(t)
			s := spec(dir)
			m, refusals, err := s.Build(rs)
			if err != nil || len(refusals) != 0 {
				t.Fatalf("build: %v %v", err, refusals)
			}
			if mm := s.Verify(m); len(mm) != 0 {
				t.Fatalf("an unchanged tree mismatched: %v", mm)
			}
			mutate(t, dir)
			if len(s.Verify(m)) == 0 {
				t.Fatal("a mutated traced input still verifies: a false hit")
			}
		})
	}
}

func TestKeyIsTheSameAtAnotherPath(t *testing.T) {
	d1, rs1 := fixture(t)
	d2, rs2 := fixture(t)
	m1, _, _ := spec(d1).Build(rs1)
	m2, _, _ := spec(d2).Build(rs2)
	if Key("p", m1) != Key("p", m2) {
		t.Fatal("two checkouts of one tree key differently")
	}
}

func TestBuildRefuses(t *testing.T) {
	dir, rs := fixture(t)
	s := spec(dir)
	in := filepath.Join(dir, "src/a.go")
	rw := rs
	rw.Writes = []string{in}
	if _, r, _ := s.Build(rw); !contains(r, RefuseRWOverlap) {
		t.Errorf("read-and-written: %v", r)
	}
	lw := rs
	lw.Writes = []string{filepath.Join(dir, "src/out.txt")}
	if _, r, _ := s.Build(lw); !contains(r, RefuseSelfListing) {
		t.Errorf("listed dir written: %v", r)
	}
	gap := rs
	gap.Gaps = append(gap.Gaps, readset.Gap{Kind: "io-uring-used", Count: 1})
	if _, r, _ := s.Build(gap); !contains(r, RefuseIncomplete) {
		t.Errorf("a gap: %v", r)
	}
	un := rs
	un.Reads = append([]string{}, rs.Reads...)
	if err := os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, "dangling")); err != nil {
		t.Fatal(err)
	}
	un.Reads = append(un.Reads, filepath.Join(dir, "dangling")) // exists as a link, cannot be read
	if _, r, _ := s.Build(un); !contains(r, RefuseUnhashable) {
		t.Errorf("unhashable: %v", r)
	}
	scratch := s
	scratch.Scratch = []string{filepath.Join(dir, "src")}
	m, r, _ := scratch.Build(rs)
	if len(r) != 0 || m.size() != 0 {
		t.Errorf("scratch contents entered the key: %v %v", m, r)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func record(t *testing.T, sh *Shadow, s Spec, rs readset.ReadSet, runErr error) Event {
	t.Helper()
	ev, err := sh.Begin(s).Finish(&rs, runErr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestShadowWouldHitThenMissAfterEdit(t *testing.T) {
	dir, rs := fixture(t)
	sh := &Shadow{Store: Store{Dir: t.TempDir()}}
	s := spec(dir)
	if ev := record(t, sh, s, rs, nil); ev.Decision.WouldHit || !ev.Servable {
		t.Fatalf("first run: %+v", ev)
	}
	if d := sh.Begin(s).Decision(); !d.WouldHit {
		t.Fatalf("an identical tree should be a would-hit: %+v", d)
	}
	write(t, filepath.Join(dir, "src/a.go"), "package changed")
	if d := sh.Begin(s).Decision(); d.WouldHit {
		t.Fatalf("an edited input should miss: %+v", d)
	}
}

func TestFailedAndRefusedRunsAreNeverCandidates(t *testing.T) {
	dir, rs := fixture(t)
	sh := &Shadow{Store: Store{Dir: t.TempDir()}}
	s := spec(dir)
	record(t, sh, s, rs, errors.New("exit status 1"))
	if d := sh.Begin(s).Decision(); d.WouldHit {
		t.Fatalf("a failing run served: %+v", d)
	}
	bad := rs
	bad.Gaps = append(bad.Gaps, readset.Gap{Kind: "notification-lost", Count: 1})
	record(t, sh, s, bad, nil)
	if d := sh.Begin(s).Decision(); d.WouldHit {
		t.Fatalf("an incomplete read set served: %+v", d)
	}
}

func TestMoreThanMaxCandidatesIsAMiss(t *testing.T) {
	dir, rs := fixture(t)
	sh := &Shadow{Store: Store{Dir: t.TempDir()}}
	s := spec(dir)
	pre, _ := s.PreKey()
	for i := 0; i <= MaxCandidates; i++ {
		m := Manifest{Reads: []Item{{Path: "./n", Digest: string(rune('a' + i))}}}
		if err := sh.Store.Put(Entry{V: Version, Pre: pre, Key: Key(pre, m), Manifest: m, Verdict: "pass", Servable: true}); err != nil {
			t.Fatal(err)
		}
	}
	record(t, sh, s, rs, nil)
	if d := sh.Begin(s).Decision(); d.WouldHit || d.Reason != "too-many-entries" {
		t.Fatalf("%+v", d)
	}
}

// Shadow mode cannot cause a skip: with a would-hit waiting in the store, Run
// still executes the command once and returns its own verdict.
func TestShadowRunNeverSkipsAndKeepsTheVerdict(t *testing.T) {
	dir, rs := fixture(t)
	sh := &Shadow{Store: Store{Dir: t.TempDir()}}
	s := spec(dir)
	record(t, sh, s, rs, nil)
	if !sh.Begin(s).Decision().WouldHit {
		t.Fatal("setup: no would-hit")
	}
	for _, tc := range []struct {
		name string
		sh   string
		fail bool
	}{{"pass", "echo ran >> $M", false}, {"fail", "echo ran >> $M; exit 3", true}} {
		t.Run(tc.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "marker")
			cmd := exec.Command("sh", "-c", tc.sh)
			cmd.Env = append(os.Environ(), "M="+marker)
			ev, err := sh.Run(s, cmd)
			if (err != nil) != tc.fail {
				t.Fatalf("verdict changed: err=%v", err)
			}
			b, _ := os.ReadFile(marker)
			if string(b) != "ran\n" {
				t.Fatalf("the command ran %q times, want exactly once", string(b))
			}
			if tc.fail && ev.Verdict != "fail" {
				t.Fatalf("event verdict %q", ev.Verdict)
			}
		})
	}
}

func TestShadowRunSurvivesAnUnwritableStore(t *testing.T) {
	file := filepath.Join(t.TempDir(), "afile")
	write(t, file, "x")
	sh := &Shadow{Store: Store{Dir: filepath.Join(file, "sub")}} // a path under a regular file
	s := spec(t.TempDir())
	if _, err := sh.Run(s, exec.Command("true")); err != nil {
		t.Fatalf("a broken store changed the verdict: %v", err)
	}
	if _, err := sh.Run(Spec{}, exec.Command("true")); err != nil {
		t.Fatalf("a bad spec changed the verdict: %v", err)
	}
	if _, err := sh.Run(s, exec.Command("false")); err == nil {
		t.Fatal("a failing command passed")
	}
}

func TestBuildRefusesAProbeOrExecTheRunThenWrote(t *testing.T) {
	dir, rs := fixture(t)
	s := spec(dir)
	marker := filepath.Join(dir, "src/missing_test.go") // probed absent in the fixture
	probed := rs
	probed.Writes = []string{marker}
	if _, r, _ := s.Build(probed); !contains(r, RefuseRWOverlap) {
		t.Errorf("a probed path the run then created: %v", r)
	}
	tool := filepath.Join(dir, "bin/tool")
	write(t, tool, "#!/bin/sh\n")
	ex := rs
	ex.Execs = []string{tool}
	ex.Writes = []string{tool}
	if _, r, _ := s.Build(ex); !contains(r, RefuseRWOverlap) {
		t.Errorf("an executable the run replaced: %v", r)
	}
}

func TestEntryKeepsNoArgv(t *testing.T) {
	dir, rs := fixture(t)
	sh := &Shadow{Store: Store{Dir: t.TempDir()}}
	s := spec(dir)
	s.Argv = []string{"tool", "--token=hunter2"}
	record(t, sh, s, rs, nil)
	pre, _ := s.PreKey()
	ents, _, _ := sh.Store.Candidates(pre, false)
	if len(ents) != 1 {
		t.Fatalf("%d entries", len(ents))
	}
	var b []byte
	b, _ = os.ReadFile(sh.Store.path(pre, ents[0].Key))
	if strings.Contains(string(b), "hunter2") {
		t.Fatalf("the entry holds a credential-bearing argument:\n%s", b)
	}
}

func TestExecPermissionAndScratchBinaries(t *testing.T) {
	dir, rs := fixture(t)
	s := spec(dir)
	tool := filepath.Join(dir, "bin/tool")
	write(t, tool, "#!/bin/sh\n")
	if err := os.Chmod(tool, 0o755); err != nil {
		t.Fatal(err)
	}
	ex := rs
	ex.Execs = []string{tool}
	m, r, _ := s.Build(ex)
	if len(r) != 0 {
		t.Fatal(r)
	}
	if err := os.Chmod(tool, 0o644); err != nil {
		t.Fatal(err)
	}
	if len(s.Verify(m)) == 0 {
		t.Fatal("removing the execute bit kept the key: a false hit")
	}
	// A test binary built and run under scratch is neither an input nor an overlap.
	scratch := filepath.Join(dir, "tmpbuild")
	bin := filepath.Join(scratch, "pkg.test")
	write(t, bin, "bin")
	sc := rs
	sc.Execs, sc.Writes = []string{bin}, []string{bin}
	s.Scratch = []string{scratch}
	if m, r, _ := s.Build(sc); len(r) != 0 || len(m.Execs) != 0 {
		t.Fatalf("scratch binary: %v %v", m.Execs, r)
	}
}

func TestRelaxedWouldHitIgnoresOnlyRecorderGaps(t *testing.T) {
	dir, rs := fixture(t)
	sh := &Shadow{Store: Store{Dir: t.TempDir()}}
	s := spec(dir)
	gap := rs
	gap.Gaps = append(gap.Gaps, readset.Gap{Kind: "io-uring-used", Count: 1})
	record(t, sh, s, gap, nil)
	d := sh.Begin(s).Decision()
	if d.WouldHit || !d.WouldHitRelaxed {
		t.Fatalf("a gap-only refusal: strict must miss and relaxed must hit: %+v", d)
	}
	// A read-and-written input is not a gap: relaxed must still refuse it.
	sh2 := &Shadow{Store: Store{Dir: t.TempDir()}}
	rw := rs
	rw.Writes = []string{filepath.Join(dir, "src/a.go")}
	record(t, sh2, s, rw, nil)
	if d := sh2.Begin(s).Decision(); d.WouldHit || d.WouldHitRelaxed {
		t.Fatalf("%+v", d)
	}
}

func TestAnAbsentReadOrExecIsAProbe(t *testing.T) {
	dir, rs := fixture(t)
	s := spec(dir)
	ab := rs
	ab.Reads = append([]string{}, rs.Reads...)
	ab.Reads = append(ab.Reads, filepath.Join(dir, "no/such/.gitignore"))
	ab.Execs = []string{filepath.Join(dir, "bin/gcc")}
	m, r, _ := s.Build(ab)
	if len(r) != 0 {
		t.Fatalf("refusals %v", r)
	}
	write(t, filepath.Join(dir, "no/such/.gitignore"), "x")
	if len(s.Verify(m)) == 0 {
		t.Fatal("the file appearing at an absent opened path kept the key")
	}
}

func TestAFifoExecIsNotReadAndAReplacedInterpreterIsRefused(t *testing.T) {
	dir, rs := fixture(t)
	s := spec(dir)
	fifo := filepath.Join(dir, "bin/fifo")
	if err := os.MkdirAll(filepath.Dir(fifo), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("no fifo: %v", err)
	}
	ex := rs
	ex.Execs = []string{fifo}
	done := make(chan struct{})
	go func() { s.Build(ex); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Build hung on a FIFO exec")
	}
	interp := filepath.Join(dir, "bin/interp")
	write(t, interp, "x")
	script := filepath.Join(dir, "bin/script")
	write(t, script, "#!"+interp+"\n")
	re := rs
	re.Execs, re.Writes = []string{script}, []string{interp}
	if _, r, _ := s.Build(re); !contains(r, RefuseRWOverlap) {
		t.Fatalf("a replaced interpreter: %v", r)
	}
}

func TestProbeKeysPermissionAndAliasedWritesOverlap(t *testing.T) {
	dir, rs := fixture(t)
	s := spec(dir)
	tool := filepath.Join(dir, "bin/tool")
	write(t, tool, "x")
	if err := os.Chmod(tool, 0o755); err != nil {
		t.Fatal(err)
	}
	pr := rs
	pr.Probes = append([]readset.Probe{}, rs.Probes...)
	pr.Probes = append(pr.Probes, readset.Probe{Path: tool, Syscall: "faccessat"})
	m, _, _ := s.Build(pr)
	if err := os.Chmod(tool, 0o644); err != nil {
		t.Fatal(err)
	}
	if len(s.Verify(m)) == 0 {
		t.Fatal("a changed execute bit kept the probe's answer")
	}
	// Read through a link, overwrite by the target's own name.
	link := filepath.Join(dir, "src/link.go")
	if err := os.Symlink(filepath.Join(dir, "src/a.go"), link); err != nil {
		t.Fatal(err)
	}
	al := rs
	al.Reads = []string{link}
	al.Writes = []string{filepath.Join(dir, "src/a.go")}
	if _, r, _ := s.Build(al); !contains(r, RefuseRWOverlap) {
		t.Fatalf("a symlinked read of a written file: %v", r)
	}
}

func TestAStoreInsideACheckoutCannotBeRedirectedBySymlinks(t *testing.T) {
	victim := filepath.Join(t.TempDir(), "victim")
	write(t, victim, "keep")
	root := t.TempDir()
	if err := os.Symlink(victim, filepath.Join(root, "shadow.jsonl")); err != nil {
		t.Fatal(err)
	}
	st := Store{Dir: root}
	if err := st.Append(Event{Step: "x"}); err == nil {
		t.Fatal("Append followed a symlink")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("the victim was written: %q", b)
	}
	elsewhere := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "entries"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(root, "entries", "ab")); err != nil {
		t.Fatal(err)
	}
	pre := "ab" + strings.Repeat("0", 62)
	if err := st.Put(Entry{Pre: pre, Key: "k"}); err == nil {
		t.Fatal("Put followed a symlinked directory")
	}
	if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
		t.Fatalf("an entry landed outside the store: %v", ents)
	}
}

func TestTheTreeIsNeverScratch(t *testing.T) {
	dir, rs := fixture(t)
	s := spec(dir)
	s.Scratch = []string{filepath.Dir(dir)} // TMPDIR is the checkout's parent
	m, _, _ := s.Build(rs)
	if len(m.Reads) == 0 {
		t.Fatal("the checkout's own reads were dropped as scratch")
	}
}

func TestAnEntryThatIsNotARegularBoundedFileIsNeverRead(t *testing.T) {
	dir, rs := fixture(t)
	sh := &Shadow{Store: Store{Dir: t.TempDir()}}
	s := spec(dir)
	record(t, sh, s, rs, nil)
	pre, _ := s.PreKey()
	d := filepath.Dir(sh.Store.path(pre, "x"))
	if err := os.Symlink("/dev/zero", filepath.Join(d, "evil.json")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(d, "fifo.json"), 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan Decision, 1)
	go func() { done <- sh.Begin(s).Decision() }()
	select {
	case dec := <-done:
		if !dec.WouldHit {
			t.Fatalf("the genuine entry was lost behind the planted ones: %+v", dec)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Begin hung or exhausted memory on a planted entry")
	}
}

func TestAppendNeverBlocksOnAFifo(t *testing.T) {
	root := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(root, "shadow.jsonl"), 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	go func() { done <- (Store{Dir: root}).Append(Event{Step: "x"}) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("wrote an event into a FIFO")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Append hung on a FIFO with no reader")
	}
}

func TestAManifestNamingTheKernelIsNeverVerified(t *testing.T) {
	dir, _ := fixture(t)
	s := spec(dir)
	m := Manifest{Reads: []Item{{Path: "/sys/kernel/tracing/trace_pipe", Digest: "x"}}}
	done := make(chan []Mismatch, 1)
	go func() { done <- s.Verify(m) }()
	select {
	case mm := <-done:
		if len(mm) == 0 {
			t.Fatal("a kernel path verified")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Verify blocked on a kernel file")
	}
}

func TestMoreEntriesThanTheCapAreNotReadAtAll(t *testing.T) {
	st := Store{Dir: t.TempDir()}
	pre := "cd" + strings.Repeat("0", 62)
	d := filepath.Dir(st.path(pre, "x"))
	if err := os.MkdirAll(d, 0o750); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= MaxCandidates; i++ {
		write(t, filepath.Join(d, strings.Repeat("a", i+1)+".json"), "{")
	}
	if _, many, err := st.Candidates(pre, false); err != nil || !many {
		t.Fatalf("many=%v err=%v", many, err)
	}
}

func TestALinkIntoTheKernelIsNeverHashed(t *testing.T) {
	dir, _ := fixture(t)
	link := filepath.Join(dir, "src/pipe")
	if err := os.Symlink("/proc/self/environ", link); err != nil {
		t.Fatal(err)
	}
	if d, ok := fileDigest(link); ok || !strings.Contains(d, "volatile") {
		t.Fatalf("a link to /proc was hashed: %q %v", d, ok)
	}
}

func TestRefusedAndFailedRunsDoNotFillTheCandidateDirectory(t *testing.T) {
	dir, rs := fixture(t)
	sh := &Shadow{Store: Store{Dir: t.TempDir()}}
	s := spec(dir)
	bad := rs
	bad.Writes = []string{filepath.Join(dir, "src/a.go")} // read and written: refused, not relaxed
	for i := 0; i < MaxCandidates+5; i++ {
		write(t, filepath.Join(dir, "src/n.go"), strings.Repeat("x", i+1))
		record(t, sh, s, bad, nil)
		record(t, sh, s, rs, errors.New("exit status 1"))
	}
	write(t, filepath.Join(dir, "src/n.go"), "n")
	record(t, sh, s, rs, nil)
	if d := sh.Begin(s).Decision(); !d.WouldHit {
		t.Fatalf("junk entries starved the one real candidate: %+v", d)
	}
}

func TestAShebangReadNeverFollowsALinkIntoTheKernel(t *testing.T) {
	dir, _ := fixture(t)
	link := filepath.Join(dir, "bin/fakeexec")
	if err := os.MkdirAll(filepath.Dir(link), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/proc/self/cmdline", link); err != nil {
		t.Fatal(err)
	}
	if got := shebang(link); got != "" {
		t.Fatalf("read through a kernel link: %q", got)
	}
}
