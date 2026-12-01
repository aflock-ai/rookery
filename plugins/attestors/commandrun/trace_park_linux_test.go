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

// docs/design/planned/trace-core-shared-pipeline.md section 5: the ptrace
// tracer hashes an opened file or an exec'd image while it holds that tracee,
// on the tracer thread, so one slow hash (ebpf.SettleForRead sleeps up to
// 50 ms) stalls every other tracee. These tests pin the replacement: the
// tracee stays parked and the tracer goes on serving the rest.

package commandrun

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

// parkGate blocks the hash of a path ending in suffix until release exists,
// or until its own deadline. A tracer that hashes on its own thread cannot
// serve the tracee that creates release, so the gate times out; a tracer
// that parks the tracee serves it, and the gate is released by it.
type parkGate struct {
	suffix   string
	release  string
	hits     atomic.Int64
	timedOut atomic.Bool
}

func (g *parkGate) install(t *testing.T) {
	t.Helper()
	prev := ptraceHashGate
	ptraceHashGate = func(kind, path string) {
		if !strings.HasSuffix(path, g.suffix) {
			return
		}
		g.hits.Add(1)
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(g.release); err == nil {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
		g.timedOut.Store(true)
	}
	t.Cleanup(func() { ptraceHashGate = prev })
}

func parkTestEnv(t *testing.T) {
	t.Helper()
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
}

func TestParkedOpenHashLetsTheTracerServeOtherTracees(t *testing.T) {
	parkTestEnv(t)
	dir := t.TempDir()
	slow := filepath.Join(dir, "slow.txt")
	if err := os.WriteFile(slow, []byte("slow"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := &parkGate{suffix: "/slow.txt", release: filepath.Join(dir, "release")}
	g.install(t)

	sh := copyExecutable(t, "sh", filepath.Join(dir, "bin"))
	_, err := runAutoTraced(t, dir, []string{sh, "-c", "cat slow.txt >/dev/null & sleep 0.2; touch release; wait"})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if g.hits.Load() == 0 {
		t.Fatal("the gate never saw the hash of slow.txt: the test did not stage the case")
	}
	if g.timedOut.Load() {
		t.Fatal("the hash of slow.txt held the tracer thread: the process that was meant to release it " +
			"could not be served until the gate gave up. A hash must hold its own tracee, not the tracer.")
	}
}

func TestParkedExecHashLetsTheTracerServeOtherTracees(t *testing.T) {
	parkTestEnv(t)
	dir := t.TempDir()
	slowbin := copyExecutable(t, "true", filepath.Join(dir, "bin"))
	if err := os.Rename(slowbin, filepath.Join(dir, "slowbin")); err != nil {
		t.Fatal(err)
	}
	g := &parkGate{suffix: "slowbin", release: filepath.Join(dir, "release")}
	g.install(t)

	sh := copyExecutable(t, "sh", filepath.Join(dir, "bin"))
	_, err := runAutoTraced(t, dir, []string{sh, "-c", "./slowbin & sleep 0.2; touch release; wait"})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if g.hits.Load() == 0 {
		t.Fatal("the gate never saw the exec of slowbin: the test did not stage the case")
	}
	if g.timedOut.Load() {
		t.Fatal("hashing the exec'd image held the tracer thread: the process that was meant to release " +
			"it could not be served until the gate gave up")
	}
}

// A tracee killed while it is parked is reported as an exit; the late hash
// result must not resume it (its tid may already belong to someone else) and
// the trace must finish.
func TestParkedTraceeKilledWhileParkedDoesNotHangTheTrace(t *testing.T) {
	parkTestEnv(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "slow.txt"), []byte("slow"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := &parkGate{suffix: "/slow.txt", release: filepath.Join(dir, "release")}
	g.install(t)

	sh := copyExecutable(t, "sh", filepath.Join(dir, "bin"))
	script := "cat slow.txt >/dev/null & p=$!; sleep 0.2; kill -9 $p; touch release; wait $p; true"
	rc, err := runAutoTraced(t, dir, []string{sh, "-c", script})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if g.hits.Load() == 0 {
		t.Fatal("the gate never saw the hash of slow.txt: the test did not stage the case")
	}
	if g.timedOut.Load() {
		t.Fatal("the hash held the tracer thread (see TestParkedOpenHashLetsTheTracerServeOtherTracees)")
	}
	if findProgram(rc, "cat") == nil && len(rc.Processes) < 2 {
		t.Fatalf("the killed process is missing from the record: %d processes", len(rc.Processes))
	}
}

// normalizedEvidence is what a verifier reads from the processes of a run,
// without pids: per process, its program, command line, every opened file with
// its digest, and the executed-image digest with its label. A file under /proc
// is left out: its path names a pid and its bytes describe that one process
// (Ubuntu 26.04's uutils cat reads /proc/<pid>/maps, #15538), so two runs can
// never agree on it, parked or not.
func normalizedEvidence(rc *CommandRun) []string {
	out := make([]string, 0, len(rc.Processes))
	for i := range rc.Processes {
		p := &rc.Processes[i]
		var files []string
		for path, d := range p.OpenedFiles {
			if strings.HasPrefix(path, "/proc/") {
				continue
			}
			files = append(files, fmt.Sprintf("%s=%s", path, firstHex(d)))
		}
		sort.Strings(files)
		out = append(out, fmt.Sprintf("prog=%s cmd=%q exe=%s src=%s why=%s progdigest=%s files=[%s]",
			p.Program, p.Cmdline, firstHex(p.ExeDigest), p.ExeDigestSource, p.ExeDigestDowngradeReason,
			firstHex(p.ProgramDigest), strings.Join(files, " ")))
	}
	sort.Strings(out)
	return out
}

// The point of parking is that nothing the record says may change. The same
// build, traced with hashing inline and with hashing parked, must produce the
// same evidence.
func TestParkedHashEvidenceMatchesInlineHashing(t *testing.T) {
	parkTestEnv(t)
	dir := t.TempDir()
	for name, body := range map[string]string{"in1.txt": "one", "in2.txt": "two"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sh := copyExecutable(t, "sh", filepath.Join(dir, "bin"))
	tool := copyExecutable(t, "true", filepath.Join(dir, "bin"))
	// Fresh files (a build reads what it just wrote), repeated opens, an exec by
	// absolute path and an exec that fails.
	script := strings.Join([]string{
		"printf alpha > a.txt", "printf beta > b.txt",
		"cat a.txt b.txt in1.txt in2.txt > c.txt",
		"cat c.txt in1.txt a.txt >/dev/null",
		tool, tool,
		"./no-such-program 2>/dev/null; true",
	}, "; ")

	run := func(inline bool) ([]string, int64) {
		hashInlineForTest = inline
		defer func() { hashInlineForTest = false }()
		before := parkedHashJobs.Load()
		rc, err := runAutoTraced(t, dir, []string{sh, "-c", script})
		if err != nil {
			t.Fatalf("traced run (inline hash %v): %v", inline, err)
		}
		return normalizedEvidence(rc), parkedHashJobs.Load() - before
	}
	inline, nInline := run(true)
	// The retired kill switch is set for the parked run: nothing reads it,
	// so the run parks all the same.
	t.Setenv("CILOCK_PTRACE_ASYNC_HASH", "off")
	parked, nParked := run(false)

	if nInline != 0 {
		t.Errorf("the inline control parked %d hashes; it must hash inline", nInline)
	}
	if nParked == 0 {
		t.Error("a run with CILOCK_PTRACE_ASYNC_HASH=off parked no hash: the retired switch is still read, or the test is not exercising the parked path")
	}
	if len(inline) != len(parked) {
		t.Fatalf("process count differs: inline %d, parked %d", len(inline), len(parked))
	}
	for i := range inline {
		if inline[i] != parked[i] {
			t.Errorf("evidence differs between inline and parked hashing\n inline: %s\n parked: %s", inline[i], parked[i])
		}
	}
}

// One hash for an image that was proven: when /proc/<pid>/exe was measured
// under a write-protection proof and argv[0] names the same inode, the second
// hash is skipped and the digest is the one already taken.
func TestMeasureExecutedImageHashesTheSameInodeOnce(t *testing.T) {
	dir := t.TempDir()
	image := filepath.Join(dir, "image")
	body := []byte("an executable image, same inode under two names")
	if err := os.WriteFile(image, body, 0o755); err != nil {
		t.Fatal(err)
	}
	// Age the file past the settle window so the sleep is not what is measured.
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(image, old, old); err != nil {
		t.Fatal(err)
	}
	exeLink := filepath.Join(dir, "exe-link")
	if err := os.Symlink(image, exeLink); err != nil {
		t.Skip("no symlinks:", err)
	}
	pctx := newDigestTestContext(t)
	procInfo := pctx.getProcInfo(1)

	before := pathResolutions.Load()
	pctx.measureExecutedImage(procInfo, exeLink, image)
	resolutions := pathResolutions.Load() - before

	if procInfo.ExeDigestSource != ExeDigestSourceMappedImage {
		t.Skipf("this kernel or filesystem does not prove write-protection (source %q, reason %q); "+
			"the dedupe is conditional on the proof", procInfo.ExeDigestSource, procInfo.ExeDigestDowngradeReason)
	}
	if resolutions != 1 {
		t.Errorf("the image was resolved for hashing %d times, want 1: the mapped image and argv[0] are one inode", resolutions)
	}
	if got, want := firstHex(procInfo.ProgramDigest), sha256Hex(t, body); got != want {
		t.Errorf("ProgramDigest = %s, want %s", got, want)
	}
	if got, want := firstHex(procInfo.ExeDigest), sha256Hex(t, body); got != want {
		t.Errorf("ExeDigest = %s, want %s", got, want)
	}
}

// The dedupe is for the same inode only. A program path that names a
// different file is hashed on its own, and its digest is its own.
func TestMeasureExecutedImageHashesADifferentProgramPathItself(t *testing.T) {
	dir := t.TempDir()
	image := filepath.Join(dir, "image")
	other := filepath.Join(dir, "other")
	imageBody := []byte("the image the process is running")
	otherBody := []byte("a different file argv[0] names")
	for path, body := range map[string][]byte{image: imageBody, other: otherBody} {
		if err := os.WriteFile(path, body, 0o755); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-time.Minute)
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	pctx := newDigestTestContext(t)
	procInfo := pctx.getProcInfo(1)

	before := pathResolutions.Load()
	pctx.measureExecutedImage(procInfo, image, other)
	resolutions := pathResolutions.Load() - before

	if got, want := firstHex(procInfo.ProgramDigest), sha256Hex(t, otherBody); got != want {
		t.Errorf("ProgramDigest = %s, want %s: argv[0] names a different file than the image", got, want)
	}
	if procInfo.ExeDigestSource == ExeDigestSourceMappedImage {
		if got, want := firstHex(procInfo.ExeDigest), sha256Hex(t, imageBody); got != want {
			t.Errorf("ExeDigest = %s, want %s", got, want)
		}
		if resolutions != 2 {
			t.Errorf("resolved %d times, want 2 (two different files)", resolutions)
		}
	}
}

// A sibling thread shares the tracee's fd table and can close the number the
// open returned and reuse it for another file. The hash must be of the
// descriptor pinned at the stop, not of whatever the number names when the
// goroutine gets to it. The gate stands in for that late moment: it runs in
// the hash goroutine after the pin and swaps the number before the hash.
func TestParkedOpenHashesThePinnedDescriptorNotTheNumber(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.txt"), filepath.Join(dir, "b.txt")
	for path, body := range map[string]string{a: "the file the open returned", b: "another file on the same number"} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-time.Minute)
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	fa, err := os.Open(a) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fa.Close() }()
	fb, err := os.Open(b) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fb.Close() }()

	prev := ptraceHashGate
	ptraceHashGate = func(kind, path string) {
		if kind == "open" {
			// The number now names b.
			if err := unix.Dup2(int(fb.Fd()), int(fa.Fd())); err != nil {
				t.Errorf("dup2: %v", err)
			}
		}
	}
	t.Cleanup(func() { ptraceHashGate = prev })

	pctx := newDigestTestContext(t)
	pctx.initPark()
	if !pctx.park.enabled {
		t.Skip("parking is switched off in this environment")
	}
	pid := liveThread(t)
	procInfo := pctx.getProcInfo(pid)
	pctx.recordOpenAt(pid, pendingOpen{path: a, dirfd: unix.AT_FDCWD, flags: unix.O_RDONLY}, int64(fa.Fd()))
	pctx.waitParked()

	got := procInfo.OpenedFiles[a]
	if got == nil {
		t.Fatalf("no digest recorded for a.txt (%s)", parkOpenDiag(pctx, procInfo, a))
	}
	if want := sha256Hex(t, []byte("the file the open returned")); firstHex(got) != want {
		t.Fatalf("digest of a.txt = %s, want %s: the hash followed the descriptor number to another file", firstHex(got), want)
	}
}

// A tracee that exited while parked, or whose tid now belongs to a task that
// exec'd into it, must not be resumed by the hash that was started for the old
// one: PTRACE_CONT on a reused tid would release someone else's stop.
func TestParkedHashNeverResumesATidItNoLongerOwns(t *testing.T) {
	pctx := newDigestTestContext(t)
	pctx.initPark()
	if !pctx.park.enabled {
		t.Skip("parking is switched off in this environment")
	}
	var resumed []int
	pctx.park.resumeFn = func(pid, sig int) error { resumed = append(resumed, pid); return nil }

	release := make(chan struct{})
	applied := 0
	started := func(tid int) {
		if !pctx.tryPark(tid, func() func() { <-release; return func() { applied++ } }) {
			t.Fatalf("tryPark(%d) refused", tid)
		}
		pctx.parkedNow(tid, 0)
	}
	started(101) // stays parked: must be resumed
	started(102) // exits while parked: must not be resumed
	started(103) // its tid is re-parked by a new task: only the new job resumes
	pctx.unpark(102)
	pctx.unpark(103)
	started(103)
	close(release)
	pctx.waitParked()
	if len(resumed) != 0 {
		t.Fatalf("waitParked resumed %v; at the end of a trace nothing is resumed", resumed)
	}

	// Same sequence through the loop's drain, which does resume.
	pctx = newDigestTestContext(t)
	pctx.initPark()
	pctx.park.resumeFn = func(pid, sig int) error { resumed = append(resumed, pid); return nil }
	release = make(chan struct{})
	applied = 0
	started(101)
	started(102)
	started(103)
	pctx.unpark(102)
	pctx.unpark(103)
	started(103)
	close(release)
	for pctx.park.inflight > 0 {
		pctx.drainParked()
		time.Sleep(time.Millisecond)
	}
	got := map[int]int{}
	for _, pid := range resumed {
		got[pid]++
	}
	if got[101] != 1 || got[102] != 0 || got[103] != 1 {
		t.Errorf("resumed %v: want 101 once, 102 never, 103 once (only the job that still owns the tid)", resumed)
	}
	if applied != 4 {
		t.Errorf("applied %d results, want all 4: a result for a tracee that left must still reach the record", applied)
	}
}

// --- Codex round 1 on #13435 ---

// siblingExecEnv makes this test binary, run as a tracee, open the named slow
// file on its main thread while another thread execs the named program. The
// main thread's open is held by the test's hash gate, which creates
// <slow>.parked once the leader is parked; the other thread waits for that
// file before it execs, so the exec arrives while the leader is parked.
const siblingExecEnv = "COMMANDRUN_TEST_SIBLING_EXEC"

func init() {
	if v := os.Getenv(siblingExecEnv); v != "" {
		os.Exit(openWhileSiblingExecs(v))
	}
}

func openWhileSiblingExecs(spec string) int {
	parts := strings.SplitN(spec, ":", 2)
	slow, prog := parts[0], parts[1]
	runtime.LockOSThread() // the main goroutine stays the thread group leader
	started := make(chan struct{})
	go func() {
		runtime.LockOSThread() // a non-leader thread
		close(started)
		deadline := time.Now().Add(20 * time.Second)
		for {
			if _, err := os.Stat(slow + ".parked"); err == nil {
				break
			}
			if time.Now().After(deadline) {
				os.Exit(3) // the leader was never parked on the slow open
			}
			time.Sleep(time.Millisecond)
		}
		// argv[0] is "true", not the renamed file's name: a multi-call
		// `true` (Wolfi's coreutils, busybox) dispatches on argv[0] and
		// exits 1 for a name it does not know.
		_ = syscall.Exec(prog, []string{"true"}, os.Environ())
		os.Exit(7)
	}()
	// This binary is linked with cgo, and glibc opens and closes
	// /sys/devices/system/cpu/online on a thread the runtime starts. While
	// such a close runs on a sibling, the number it frees can be the one the
	// leader's open gets, and the tracer then rightly records nothing for the
	// open (openName: a churned descriptor): no hash, so the gate never runs
	// and the sibling waits for a marker that never comes. Two sync points
	// keep the case staged. The leader opens only once the sibling thread is
	// running Go code, past its own start-up; and since another runtime
	// thread can still start at any moment, the leader opens again until the
	// marker exists. The gate writes it while the leader is parked, so it is
	// there by the time a hashed open returns, and a churned open, recorded
	// nowhere, leaves the next one to be hashed.
	<-started
	for {
		if _, err := os.ReadFile(slow); err != nil {
			return 2
		}
		if _, err := os.Stat(slow + ".parked"); err == nil {
			select {}
		}
	}
}

// A non-leader thread's exec takes the leader's tid. If the leader is parked
// for a hash when that happens, the hash's completion must not resume the tid
// (which now holds the exec'd task at its PTRACE_EVENT_EXEC stop): that would
// swallow the exec and leave the new image unrecorded. The tracer holds the
// sibling at its execve entry until the parked leader has been resumed.
//
// The test waits for that hold (ptraceExecHeld) to know the case is staged.
// Were the hold removed, the record itself would still come out right on
// Linux 5.13 and later: the kernel refuses a ptrace request aimed at a task in an un-waited exec stop
// whose pid changed (ptrace_freeze_traced -> looks_like_a_spurious_pid,
// kernel/ptrace.c), so the resume fails with ESRCH and the stop survives.
// Linux 5.4 and earlier have no such check (verified against the two
// sources), and a build box on such a kernel is exactly where the ptrace
// backend runs. The behaviour this trace relies on is therefore pinned by the
// two unit tests that follow; this one is the end-to-end regression on the
// whole flow.
func TestSiblingExecWhileTheLeaderIsParkedIsRecorded(t *testing.T) {
	parkTestEnv(t)
	dir := t.TempDir()
	slow := filepath.Join(dir, "slow.txt")
	if err := os.WriteFile(slow, []byte("slow"), 0o600); err != nil {
		t.Fatal(err)
	}
	prog := copyExecutable(t, "true", filepath.Join(dir, "bin"))
	afterexec := filepath.Join(dir, "afterexec")
	if err := os.Rename(prog, afterexec); err != nil {
		t.Fatal(err)
	}
	// A handshake, not a sleep: the gate (the leader is parked while it runs)
	// tells the tracee's other thread to exec, and holds the leader until the
	// tracer has held that exec at its entry. A fixed window let a loaded box
	// run the exec outside it, and the test then passed without staging the
	// case.
	held := make(chan struct{}, 1)
	var staged atomic.Bool
	prevHeld, prevGate := ptraceExecHeld, ptraceHashGate
	ptraceExecHeld = func(int) {
		select {
		case held <- struct{}{}:
		default:
		}
	}
	ptraceHashGate = func(kind, path string) {
		if kind != "open" || !strings.HasSuffix(path, "/slow.txt") {
			return
		}
		if err := os.WriteFile(slow+".parked", nil, 0o600); err != nil {
			t.Errorf("signal the sibling thread: %v", err)
			return
		}
		select {
		case <-held:
			staged.Store(true)
		case <-time.After(20 * time.Second):
		}
	}
	t.Cleanup(func() { ptraceExecHeld, ptraceHashGate = prevHeld, prevGate })
	t.Setenv(siblingExecEnv, slow+":"+afterexec)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rc, err := runAutoTraced(t, dir, []string{self})
	if err != nil {
		t.Fatalf("traced run: %v (events naming slow.txt: %q)", err, slowEvents(rc))
	}
	if !staged.Load() {
		t.Fatalf("the sibling's exec was not held while the leader was parked: the test did not stage the case (tracee exit %d; events naming slow.txt: %q)", rc.ExitCode, slowEvents(rc))
	}
	p := findProgram(rc, "afterexec")
	if p == nil {
		progs := make([]string, 0, len(rc.Processes))
		for i := range rc.Processes {
			progs = append(progs, rc.Processes[i].Program)
		}
		t.Fatalf("the exec by a sibling thread while the leader was parked was not recorded; programs = %v", progs)
	}
	if p.ExeDigest == nil {
		t.Fatalf("the exec'd image has no digest: %+v", *p)
	}
	if rc.ExitCode != 0 {
		t.Fatalf("exit code %d, want 0 (afterexec is `true`)", rc.ExitCode)
	}
}

// slowEvents is what the trace recorded about slow.txt (its syscall events,
// unhashed opens and opened entries): why its open was not hashed, when it
// was not.
func slowEvents(rc *CommandRun) []string {
	var out []string
	for i := range rc.Processes {
		for _, ev := range rc.Processes[i].SyscallEvents {
			if strings.Contains(ev.Detail, "slow.txt") {
				out = append(out, ev.Syscall+": "+ev.Detail)
			}
		}
		for _, u := range rc.Processes[i].UnhashedOpens {
			if strings.HasSuffix(u.Path, "/slow.txt") {
				out = append(out, "unhashed: "+u.Reason)
			}
		}
		for path, d := range rc.Processes[i].OpenedFiles {
			if strings.HasSuffix(path, "/slow.txt") {
				out = append(out, fmt.Sprintf("opened: digest=%v", d != nil))
			}
		}
	}
	return out
}

// Unit form of the same rule: an exec entry in a thread group with a parked
// thread is held, and released only after the parked thread is resumed.
func TestExecEntryIsHeldWhileAThreadOfItsGroupIsParked(t *testing.T) {
	pctx := newDigestTestContext(t)
	pctx.initPark()
	if !pctx.park.enabled {
		t.Skip("parking is switched off in this environment")
	}
	pctx.threadGroup = map[int]int{100: 100, 101: 100, 200: 200}
	var resumed []int
	pctx.park.resumeFn = func(pid, sig int) error { resumed = append(resumed, pid); return nil }
	pctx.park.peekFn = func(int) (int, unix.WaitStatus, error) { return 0, 0, nil }

	release := make(chan struct{})
	if !pctx.tryPark(100, func() func() { <-release; return func() {} }) {
		t.Fatal("tryPark refused")
	}
	pctx.parkedNow(100, 0)
	pctx.keepExecPath(101, "/bin/x") // 101 is at its execve entry
	if !pctx.holdForParkedSibling(101, 0) {
		t.Fatal("an exec entry in a group with a parked thread was not held")
	}
	pctx.keepExecPath(200, "/bin/y") // another process: nothing parked there
	if pctx.holdForParkedSibling(200, 0) {
		t.Fatal("an exec entry in a group with nothing parked was held")
	}
	if len(resumed) != 0 {
		t.Fatalf("resumed %v before the parked hash finished", resumed)
	}
	close(release)
	for pctx.park.inflight > 0 {
		pctx.drainParked()
		time.Sleep(time.Millisecond)
	}
	if len(resumed) != 2 || resumed[0] != 100 || resumed[1] != 101 {
		t.Fatalf("resumed %v, want [100 101]: the parked leader first, then the held exec", resumed)
	}
}

// A parked tracee whose job finishes is resumed only when nothing new is
// pending for its tid. A report that is already pending (an exit, or the exec
// stop of a task that took the tid) is taken into the stop queue instead, and
// the tid is not resumed.
func TestParkedResumeYieldsToAPendingReport(t *testing.T) {
	pctx := newDigestTestContext(t)
	pctx.initPark()
	if !pctx.park.enabled {
		t.Skip("parking is switched off in this environment")
	}
	var resumed []int
	pctx.park.resumeFn = func(pid, sig int) error { resumed = append(resumed, pid); return nil }
	pending := map[int]unix.WaitStatus{100: unix.WaitStatus(0x057f)} // SIGTRAP|PTRACE_EVENT_EXEC<<8 stop
	pctx.park.peekFn = func(pid int) (int, unix.WaitStatus, error) {
		if st, ok := pending[pid]; ok {
			return pid, st, nil
		}
		return 0, 0, nil
	}
	if !pctx.tryPark(100, func() func() { return func() {} }) {
		t.Fatal("tryPark refused")
	}
	pctx.parkedNow(100, 0)
	for pctx.park.inflight > 0 {
		pctx.drainParked()
		time.Sleep(time.Millisecond)
	}
	if len(resumed) != 0 {
		t.Fatalf("resumed %v although a report was pending for the tid", resumed)
	}
	if len(pctx.stopQueue)-pctx.stopHead != 1 || pctx.stopQueue[pctx.stopHead].pid != 100 {
		t.Fatalf("the pending report was not queued for the loop: queue=%+v head=%d", pctx.stopQueue, pctx.stopHead)
	}
}

// The exec image is pinned at the exec stop, on the tracer thread. A measurement
// that finds the name no longer pointing at the pinned image (the pid was
// reused, or the link moved) proves nothing and labels nothing mapped-image.
func TestExecMeasurementIsBoundToThePinnedImage(t *testing.T) {
	dir := t.TempDir()
	image, other := filepath.Join(dir, "image"), filepath.Join(dir, "other")
	imageBody, otherBody := []byte("the image that exec'd"), []byte("a different program on a reused pid")
	for path, body := range map[string][]byte{image: imageBody, other: otherBody} {
		if err := os.WriteFile(path, body, 0o755); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-time.Minute)
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	exeLink := filepath.Join(dir, "exe")
	if err := os.Symlink(image, exeLink); err != nil {
		t.Skip("no symlinks:", err)
	}
	pctx := newDigestTestContext(t)

	// Positive: the pinned image, still named by the link, is measured.
	pin, err := openForHashing(exeLink)
	if err != nil {
		t.Fatal(err)
	}
	m := pctx.measureImage(pin, exeLink, image)
	_ = pin.Close()
	if m.exe == nil {
		t.Skipf("this kernel or filesystem does not prove write-protection; the binding test needs the positive case")
	}
	if got, want := firstHex(m.exe), sha256Hex(t, imageBody); got != want {
		t.Fatalf("exe digest %s, want %s", got, want)
	}

	// The link is retargeted after the pin (a reused pid runs another
	// program): the pinned bytes are still the old image's, and the proof
	// must refuse to call them this pid's mapped image.
	pin, err = openForHashing(exeLink)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pin.Close() }()
	tmp := filepath.Join(dir, "swap")
	if err := os.Symlink(other, tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, exeLink); err != nil {
		t.Fatal(err)
	}
	m = pctx.measureImage(pin, exeLink, "")
	if m.exe != nil {
		t.Fatalf("a measurement whose name no longer points at the pinned image was labelled mapped-image (%s)", firstHex(m.exe))
	}
}

// A parked exec measurement whose tracee is gone (exited, or its tid taken by
// a sibling's exec) is dropped rather than written to the record.
func TestParkedExecResultIsDroppedWhenTheTraceeLeft(t *testing.T) {
	pctx := newDigestTestContext(t)
	pctx.initPark()
	if !pctx.park.enabled {
		t.Skip("parking is switched off in this environment")
	}
	pctx.park.resumeFn = func(int, int) error { return nil }
	pctx.park.peekFn = func(int) (int, unix.WaitStatus, error) { return 0, 0, nil }
	applied := false
	release := make(chan struct{})
	if !pctx.tryParkOwned(100, func() func() { <-release; return func() { applied = true } }) {
		t.Fatal("tryParkOwned refused")
	}
	pctx.parkedNow(100, 0)
	pctx.unpark(100) // the tracee exited while parked
	close(release)
	pctx.waitParked()
	if applied {
		t.Fatal("an exec measurement for a tracee that left was applied to its record")
	}
}

// --- Codex round 2 on #13435 ---

// A report that resumeParked took off the kernel (instead of resuming the tid)
// sits in the stop queue. The wait must serve it before blocking in wait4
// again: if it was the only stopped tracee, or the last exit, a blocking wait
// would hang or return ECHILD with the report unread.
func TestWaitServesAQueuedReportBeforeBlocking(t *testing.T) {
	pctx := newDigestTestContext(t)
	pctx.initPark()
	if !pctx.park.enabled {
		t.Skip("parking is switched off in this environment")
	}
	pctx.park.resumeFn = func(pid, sig int) error { t.Fatalf("resumed %d; the report was pending", pid); return nil }
	const exited = unix.WaitStatus(0x0000) // WIFEXITED, status 0
	pctx.park.peekFn = func(pid int) (int, unix.WaitStatus, error) { return pid, exited, nil }
	if !pctx.tryPark(100, func() func() { return func() {} }) {
		t.Fatal("tryPark refused")
	}
	pctx.parkedNow(100, 0)
	// The hash finishes; the loop's next wait must hand back the queued report.
	// This process has no children, so a blocking wait4 here fails with
	// ECHILD, which is exactly the failure the queue check prevents.
	var st unix.WaitStatus
	deadline := time.Now().Add(3 * time.Second)
	for pctx.park.inflight > 0 && time.Now().Before(deadline) {
		pctx.drainParked()
		time.Sleep(time.Millisecond)
	}
	pid, err := pctx.waitStopOrParked(&st)
	if err != nil {
		t.Fatalf("waitStopOrParked blocked in wait4 with a report queued: %v", err)
	}
	if pid != 100 || st != exited {
		t.Fatalf("got pid %d status %#x, want the queued report for 100 (%#x)", pid, uint32(st), uint32(exited))
	}
}

// Two threads of one process open the same path while the file is replaced
// between them, and the LATER open's hash finishes first. The record must keep
// the digest of the EARLIER open, as inline hashing did: open order, not hash
// completion order, decides which bytes stand for the path.
func TestEarlierOpenWinsWhateverFinishesFirst(t *testing.T) {
	pctx := newDigestTestContext(t)
	pctx.initPark()
	if !pctx.park.enabled {
		t.Skip("parking is switched off in this environment")
	}
	pctx.park.resumeFn = func(int, int) error { return nil }
	pctx.park.peekFn = func(int) (int, unix.WaitStatus, error) { return 0, 0, nil }
	dir := t.TempDir()
	path := filepath.Join(dir, "input.h")
	// The two descriptors stand for the two contents the path had at the two
	// opens: the replacement is renamed over the path between them, so each
	// open's descriptor is the file its path named when it was recorded (the
	// tracer checks that, #13423), and both opens are recorded under the same
	// absolute path, which is what names the record's entry.
	replaced := filepath.Join(dir, "input.h.replaced")
	first, second := []byte("the first content\n"), []byte("the replacement content\n")
	for p, body := range map[string][]byte{path: first, replaced: second} {
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(ebpf.SettleWindow + 20*time.Millisecond)
	fa, err := os.Open(path) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fa.Close() }()

	// The first open's hash is held until the second has been applied.
	var calls atomic.Int32
	firstGo := make(chan struct{})
	var releaseFirst sync.Once
	release := func() { releaseFirst.Do(func() { close(firstGo) }) }
	// A failed setup must not leave a hash goroutine held at the gate.
	t.Cleanup(release)
	prev := ptraceHashGate
	ptraceHashGate = func(kind, p string) {
		if kind == "open" && calls.Add(1) == 1 {
			<-firstGo
		}
	}
	t.Cleanup(func() { ptraceHashGate = prev })

	// Both opens come from live threads of this process, so
	// /proc/<tid>/fd/<n> resolves to this process's descriptor table (a
	// guessed tid is not reliably a thread of ours). Neither is the leader
	// (liveThread), the second stands for a sibling of the first.
	pid := liveThread(t)
	sibling := liveThread(t)
	pctx.threadGroup = map[int]int{pid: pid, sibling: pid}
	procInfo := pctx.getProcInfo(pid)
	pctx.recordOpenAt(pid, pendingOpen{path: path, dirfd: unix.AT_FDCWD, flags: unix.O_RDONLY}, int64(fa.Fd()))
	pctx.parkedNow(pid, 0)
	// The first open's hash is at the gate before the second open happens.
	for i := 0; i < 400 && calls.Load() < 1; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	// The file is replaced, and has settled, before the second open.
	if err := os.Rename(replaced, path); err != nil {
		t.Fatal(err)
	}
	time.Sleep(ebpf.SettleWindow + 20*time.Millisecond)
	fb, err := os.Open(path) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fb.Close() }()
	pctx.recordOpenAt(sibling, pendingOpen{path: path, dirfd: unix.AT_FDCWD, flags: unix.O_RDONLY}, int64(fb.Fd()))
	pctx.parkedNow(sibling, 0)
	// Let the second finish and be applied first.
	deadline := time.Now().Add(10 * time.Second)
	for procInfo.OpenedFiles[path] == nil && time.Now().Before(deadline) {
		pctx.drainParked()
		time.Sleep(5 * time.Millisecond)
	}
	if got, want := firstHex(procInfo.OpenedFiles[path]), sha256Hex(t, second); got != want {
		_, seen := procInfo.OpenedFiles[path]
		t.Fatalf("setup: the second open's hash was not applied first (got %q, entry present=%v, hashes started=%d; %s)", got, seen, calls.Load(), parkOpenDiag(pctx, procInfo, path))
	}
	release()
	pctx.waitParked()
	if got, want := firstHex(procInfo.OpenedFiles[path]), sha256Hex(t, first); got != want {
		t.Fatalf("recorded digest = %s (the later open's), want %s (the earlier open's): hash completion order chose the evidence", got, want)
	}
}

// --- Codex round 3 on #13435 ---

// At the end of a trace nothing is resumed: a held exec entry released by the
// teardown collection would run its exec after the loop has stopped reading,
// and the exec would go unrecorded. Held tracees stay held; killSurvivors
// finds them through the seen set.
func TestTeardownDoesNotReleaseAHeldExec(t *testing.T) {
	pctx := newDigestTestContext(t)
	pctx.initPark()
	if !pctx.park.enabled {
		t.Skip("parking is switched off in this environment")
	}
	pctx.threadGroup = map[int]int{100: 100, 101: 100}
	var resumed []int
	pctx.park.resumeFn = func(pid, sig int) error { resumed = append(resumed, pid); return nil }
	pctx.park.peekFn = func(int) (int, unix.WaitStatus, error) { return 0, 0, nil }
	release := make(chan struct{})
	if !pctx.tryPark(100, func() func() { <-release; return func() {} }) {
		t.Fatal("tryPark refused")
	}
	pctx.parkedNow(100, 0)
	pctx.keepExecPath(101, "/bin/x")
	if !pctx.holdForParkedSibling(101, 0) {
		t.Fatal("exec entry was not held")
	}
	close(release)
	pctx.waitParked() // the loop has ended; this is teardown
	if len(resumed) != 0 {
		t.Fatalf("teardown resumed %v; a held exec released after the loop ends is an exec nobody records", resumed)
	}
}

// A held tracee that exits (or whose tid is taken) while held must not be
// resumed when its group's parked thread comes back: the tid may be nobody's,
// or someone else's.
func TestAHeldExecThatExitedIsNotResumed(t *testing.T) {
	pctx := newDigestTestContext(t)
	pctx.initPark()
	if !pctx.park.enabled {
		t.Skip("parking is switched off in this environment")
	}
	pctx.threadGroup = map[int]int{100: 100, 101: 100, 102: 100}
	var resumed []int
	pctx.park.resumeFn = func(pid, sig int) error { resumed = append(resumed, pid); return nil }
	pctx.park.peekFn = func(int) (int, unix.WaitStatus, error) { return 0, 0, nil }
	release := make(chan struct{})
	if !pctx.tryPark(100, func() func() { <-release; return func() {} }) {
		t.Fatal("tryPark refused")
	}
	pctx.parkedNow(100, 0)
	pctx.keepExecPath(101, "/bin/x")
	pctx.keepExecPath(102, "/bin/y")
	if !pctx.holdForParkedSibling(101, 0) || !pctx.holdForParkedSibling(102, 0) {
		t.Fatal("exec entries were not held")
	}
	pctx.unpark(101) // 101 exited while held (the loop saw its exit report)
	close(release)
	for pctx.park.inflight > 0 {
		pctx.drainParked()
		time.Sleep(time.Millisecond)
	}
	if len(resumed) != 2 || resumed[0] != 100 || resumed[1] != 102 {
		t.Fatalf("resumed %v, want [100 102]: the exited held tracee 101 must not be resumed", resumed)
	}
	if pctx.park.heldBy[101] != 0 || len(pctx.park.held) != 0 {
		t.Fatalf("stale hold state after release: held=%v heldBy=%v", pctx.park.held, pctx.park.heldBy)
	}
}

// parkOpenDiag says why an open recorded no digest, for a failure message:
// the two park tests above failed once on a loaded ubuntu2604 cell (run
// 41189846092) with the first open never reaching the hash, and the record
// alone could not say whether the served guard, the name check or the hash
// had refused it.
func parkOpenDiag(p *ptraceContext, procInfo *ProcessInfo, path string) string {
	return fmt.Sprintf("served=%v namesUnproven=%d nameRaces=%d failed=%+v unhashed=%+v events=%+v",
		p.userspaceServed[procInfo][path], p.namesUnproven, p.nameRaces, p.openFailed[procInfo][path], procInfo.UnhashedOpens, procInfo.SyscallEvents)
}

// liveThread returns the tid of a thread of this process, never the
// thread-group leader, held until the test ends: a stand-in tracee whose
// /proc entries are this process's descriptor table and the test's own
// mount namespace. The leader's are not reliably either: a test that
// unshared a mount namespace on a goroutine that landed on the leader leaves
// it there for good (Go never ends the leader), and its mountinfo then names
// none of the mounts the test opens files through
// (TestParkTestsHoldWhenTheLeaderIsInAnotherMountNS).
func liveThread(t *testing.T) int {
	t.Helper()
	tidCh, stop := make(chan int, 1), make(chan struct{})
	go func() {
		runtime.LockOSThread()
		if unix.Gettid() == unix.Getpid() {
			// On the leader: keep it, and take another thread.
			go func() {
				runtime.LockOSThread()
				tidCh <- unix.Gettid()
				<-stop
			}()
			<-stop
			return
		}
		tidCh <- unix.Gettid()
		<-stop
	}()
	tid := <-tidCh
	t.Cleanup(func() { close(stop) })
	return tid
}
