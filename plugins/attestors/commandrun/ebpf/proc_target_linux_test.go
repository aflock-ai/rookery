// jade:ring merge-queue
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

package ebpf

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// procTestConsumer opens a consumer rooted at this process, as the e2e tests do.
func procTestConsumer(t *testing.T) *Consumer {
	t.Helper()
	hasCaps, capEff := requireBPF(t)
	if missing, perr := KernelLacks(); perr == nil && len(missing) != 0 {
		t.Skipf("this kernel cannot load cilock's eBPF object, it lacks %s", strings.Join(missing, ", "))
	}
	c, err := Open()
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.BootstrapRoot(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableFilter(); err != nil {
		t.Fatal(err)
	}
	return c
}

// procEvents reads events until stop says so or ten seconds pass.
func procEvents(t *testing.T, c *Consumer, stop func(*Event) bool) {
	t.Helper()
	got := make(chan *Event, 1024)
	go func() {
		defer close(got)
		for {
			ev, err := c.Read()
			if err != nil {
				return
			}
			got <- ev
		}
	}()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case ev, ok := <-got:
			if !ok {
				t.Fatal("event stream ended")
			}
			if stop(ev) {
				return
			}
		case <-deadline:
			t.Fatal("the expected records did not arrive within 10s")
		}
	}
}

// A procfs open is answered with the task the kernel resolved, not the number
// in the path: a task in a child pid namespace that opens /proc/1/comm gets
// pid 1 in its own procfs, and the record says which host task that is.
func TestProcTargetNamesTheTaskTheKernelResolved(t *testing.T) {
	c := procTestConsumer(t)
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("no unshare to make a child pid namespace")
	}
	cmd := exec.Command("unshare", "-p", "-f", "--mount-proc", "/bin/cat", "/proc/1/comm")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("cannot make a child pid namespace with its own procfs: %v: %s", err, out)
	}
	var open *OpenatEvent
	targets := map[[2]uint64]*ProcTargetEvent{}
	procEvents(t, c, func(ev *Event) bool {
		if ev.ProcTarget != nil {
			targets[[2]uint64{ev.ProcTarget.Dev, ev.ProcTarget.Ino}] = ev.ProcTarget
		}
		if o := ev.Openat; o != nil && o.Path == "/proc/1/comm" && strings.HasPrefix(o.Comm, "cat") {
			open = o
		}
		return open != nil && targets[[2]uint64{open.Dev, open.Ino}] != nil
	})
	pt := targets[[2]uint64{open.Dev, open.Ino}]
	if pt.TGID != open.TGID || pt.Tid != open.TGID {
		t.Errorf("/proc/1/comm resolved to tid %d tgid %d, want the reader itself, host tgid %d (the path says 1)", pt.Tid, pt.TGID, open.TGID)
	}
	if open.TGID == 1 {
		t.Fatalf("the reader's host tgid is 1: not a child namespace")
	}
	if pt.Name != "comm" || pt.Start == 0 {
		t.Errorf("dentry name %q start %d, want comm and a start time", pt.Name, pt.Start)
	}
	if pt.Ns == 0 || pt.ReaderNs == 0 || pt.Ns != pt.ReaderNs {
		t.Errorf("procfs ns %d, reader ns %d: the reader mounted its own procfs, both must be the child namespace", pt.Ns, pt.ReaderNs)
	}
}

// The same inode answers reads and writes alike, and a thread of another
// process resolves to that process, not to a number that merely matches.
func TestProcTargetOfAnotherProcessIsThatProcess(t *testing.T) {
	c := procTestConsumer(t)
	sleeper := exec.Command("/bin/sleep", "5")
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() }()
	// This namespace's number is the host's unless cilock itself is in a
	// container; the reference is the sleeper's tgid as its own events name it.
	path := "/proc/" + itoa(sleeper.Process.Pid) + "/cmdline"
	cat := exec.Command("/bin/cat", path)
	if out, err := cat.CombinedOutput(); err != nil {
		t.Fatalf("cat: %v: %s", err, out)
	}
	var open *OpenatEvent
	var sleeperTGID uint32
	targets := map[[2]uint64]*ProcTargetEvent{}
	procEvents(t, c, func(ev *Event) bool {
		if ev.ProcTarget != nil {
			targets[[2]uint64{ev.ProcTarget.Dev, ev.ProcTarget.Ino}] = ev.ProcTarget
		}
		if e := ev.Execve; e != nil && e.NsTGID == uint32(sleeper.Process.Pid) {
			sleeperTGID = e.TGID
		}
		if o := ev.Openat; o != nil && o.Path == path && strings.HasPrefix(o.Comm, "cat") {
			open = o
		}
		return open != nil && sleeperTGID != 0 && targets[[2]uint64{open.Dev, open.Ino}] != nil
	})
	pt := targets[[2]uint64{open.Dev, open.Ino}]
	if pt.Name != "cmdline" {
		t.Errorf("dentry name %q, want cmdline", pt.Name)
	}
	if pt.TGID != sleeperTGID || pt.TGID == open.TGID {
		t.Errorf("%s resolved to tgid %d, want the sleeper %d and not the reader %d", path, pt.TGID, sleeperTGID, open.TGID)
	}
}

func itoa(n int) string {
	var b [20]byte
	i := len(b)
	for n > 0 || i == len(b) {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

const procRenameHelperEnv = "CILOCK_PROC_RENAME_HELPER"

// The helper renames itself through prctl and exits; it is this test binary
// run again, so it is a task of the build like any child.
func TestProcRenameHelper(t *testing.T) {
	if os.Getenv(procRenameHelperEnv) == "" {
		return // run only by TestProcRenameIsRecorded; a skip would turn the kernel matrix red
	}
	if os.Getenv(procRenameHelperEnv) == "proc" {
		// A write of the process's own comm file, from Go: no shell reads /proc.
		if err := os.WriteFile("/proc/self/comm", []byte("rn-proc\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	name := append([]byte("rn-prctl"), 0)
	if err := unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(&name[0])), 0, 0, 0); err != nil {
		t.Fatal(err)
	}
}

// Every way a task's name changes after its exec ends in one record: prctl
// PR_SET_NAME, and a write of /proc/<n>/comm, by the task itself or by another.
// An exec's own naming is not one.
func TestProcRenameIsRecorded(t *testing.T) {
	c := procTestConsumer(t)
	if !c.procRenameHook {
		if kallsymsHas(ProcRenameSymbol) {
			t.Fatalf("%s is in this kernel but the probe did not attach: renames would go unrecorded", ProcRenameSymbol)
		}
		t.Skip("__set_task_comm is not in this kernel: renames are then unobserved, and a reader places no comm (ProcCapture.RenamesObserved false)")
	}
	helper := exec.Command(os.Args[0], "-test.run=^TestProcRenameHelper$")
	helper.Env = append(os.Environ(), procRenameHelperEnv+"=1")
	if out, err := helper.CombinedOutput(); err != nil {
		t.Fatalf("helper: %v: %s", err, out)
	}
	sh := exec.Command(os.Args[0], "-test.run=^TestProcRenameHelper$")
	sh.Env = append(os.Environ(), procRenameHelperEnv+"=proc")
	if out, err := sh.CombinedOutput(); err != nil {
		t.Fatalf("proc helper: %v: %s", err, out)
	}
	var viaPrctl, viaProc bool
	execNames := 0
	procEvents(t, c, func(ev *Event) bool {
		if r := ev.ProcRename; r != nil {
			t.Logf("rename record: tid %d tgid %d by %d comm %q caller %v target %v", r.Tid, r.TGID, r.EventHeader.TGID, r.Comm, r.CallerWatched, r.TargetWatched)
			switch strings.TrimSpace(r.Comm) { // a /proc write keeps the newline echo sent
			case "rn-prctl":
				viaPrctl = r.Tid == r.EventHeader.PID && r.TGID == r.EventHeader.TGID
			case "rn-proc":
				viaProc = r.Tid == r.TGID && r.TGID == r.EventHeader.TGID // the write names the leader, whichever thread made it
			case "sh", "cat", "ebpf.test":
				execNames++
			}
		}
		return viaPrctl && viaProc
	})
	if execNames != 0 {
		t.Errorf("%d exec renames were recorded: an exec's name is the image's basename, not a rename", execNames)
	}
}

// kallsymsHas reports whether the running kernel lists sym; false when the
// list cannot be read.
func kallsymsHas(sym string) bool {
	raw, err := os.ReadFile("/proc/kallsyms")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) >= 3 && f[2] == sym {
			return true
		}
	}
	return false
}

const (
	procReplaceHelperEnv = "CILOCK_PROC_REPLACE_HELPER"
	procReplacePathsEnv  = "CILOCK_PROC_REPLACE_PATHS"
	procReplaceRounds    = 20000
)

// The opener of TestProcTargetIsOfTheFileTheKernelOpenedWhenTheDescriptorIsReplaced,
// this test binary run again as a build task (the tracer's own process is never
// watched). It opens task A's comm file in a loop while a second thread puts
// task B's comm file on the descriptor number the open just returned, and
// prints what it did: the two inodes and how many opens of A completed.
func TestProcReplaceHelper(t *testing.T) {
	if os.Getenv(procReplaceHelperEnv) == "" {
		return // run only by the test below; a skip would turn the kernel matrix red
	}
	paths := strings.Split(os.Getenv(procReplacePathsEnv), ",")
	var inos [2]uint64
	var pins [2]int
	opened := 0
	for i, p := range paths {
		fd, err := unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			opened++ // the pin of A is an open of A
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			t.Fatal(err)
		}
		inos[i], pins[i] = st.Ino, fd
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	slot := make(chan int, 1)
	go func() { // put B's file on the descriptor number the opener just got
		defer close(done)
		runtime.LockOSThread()
		for {
			select {
			case <-stop:
				return
			case fd := <-slot:
				for i := 0; i < 64; i++ {
					_ = unix.Dup3(pins[1], fd, 0)
				}
				_ = unix.Close(fd) // leave no stray descriptor behind
			default:
			}
		}
	}()
	for i := 0; i < procReplaceRounds; i++ {
		fd, err := unix.Open(paths[0], unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		opened++
		select {
		case slot <- fd:
		default:
		}
		_ = unix.Close(fd)
	}
	close(stop)
	<-done
	// One more, after the hammer stopped: it orders the stream, so every
	// record of A above has arrived once this one has.
	fd, err := unix.Open(paths[0], unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(fd)
	opened++
	os.Stdout.WriteString("RESULT " + utoa(inos[0]) + " " + utoa(inos[1]) + " " + itoa(opened) + "\n")
}

func utoa(n uint64) string { return itoa(int(n)) }

// Every completed open of a procfs pid file by a build task is answered by one
// record naming the inode the kernel opened, whatever happens to the descriptor
// afterwards. A second thread replaces the descriptor with another procfs file
// (of a different task) while the opener's syscall is returning; the opener's
// open record must then name no inode (the file the kernel opened is not the one
// the descriptor holds, and neither identity is honest), the file the kernel
// opened must still have its own record, once per open, and every open record
// that does name an inode joins to the record of that inode.
func TestProcTargetIsOfTheFileTheKernelOpenedWhenTheDescriptorIsReplaced(t *testing.T) {
	c := procTestConsumer(t)
	sleepers := [2]*exec.Cmd{exec.Command("/bin/sleep", "60"), exec.Command("/bin/sleep", "60")}
	var paths [2]string
	for i, s := range sleepers {
		if err := s.Start(); err != nil {
			t.Fatal(err)
		}
		defer func(s *exec.Cmd) { _ = s.Process.Kill(); _ = s.Wait() }(s)
		paths[i] = "/proc/" + itoa(s.Process.Pid) + "/comm"
	}
	var mu sync.Mutex
	tgid := map[uint32]uint32{} // the sleepers' pid in this namespace -> host tgid
	targets := map[[2]uint64][]*ProcTargetEvent{}
	var opens []*OpenatEvent
	go func() { // read while the opens run: the ring is finite
		for {
			ev, err := c.Read()
			if err != nil {
				return
			}
			mu.Lock()
			if e := ev.Execve; e != nil {
				tgid[e.NsTGID] = e.TGID
			}
			if o := ev.Openat; o != nil && o.Path == paths[0] {
				opens = append(opens, o)
			}
			if p := ev.ProcTarget; p != nil {
				k := [2]uint64{p.Dev, p.Ino}
				targets[k] = append(targets[k], p)
			}
			mu.Unlock()
		}
	}()
	helper := exec.Command(os.Args[0], "-test.run=^TestProcReplaceHelper$")
	helper.Env = append(os.Environ(), procReplaceHelperEnv+"=1", procReplacePathsEnv+"="+paths[0]+","+paths[1])
	out, err := helper.CombinedOutput()
	if err != nil {
		t.Fatalf("helper: %v: %s", err, out)
	}
	var inos [2]uint64
	var opened int
	if _, err := fmt.Sscanf(string(out[strings.Index(string(out), "RESULT "):]), "RESULT %d %d %d", &inos[0], &inos[1], &opened); err != nil {
		t.Fatalf("helper output %q: %v", out, err)
	}
	perA := func() int {
		n := 0
		for k, ts := range targets {
			if k[1] == inos[0] {
				n += len(ts)
			}
		}
		return n
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		mu.Lock()
		n, nopens := perA(), len(opens)
		mu.Unlock()
		if (n >= opened && nopens >= opened) || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	want := [2]uint32{tgid[uint32(sleepers[0].Process.Pid)], tgid[uint32(sleepers[1].Process.Pid)]}
	if want[0] == 0 || want[1] == 0 {
		t.Fatalf("no exec event for the sleepers: %v", tgid)
	}
	t.Logf("inodes A %d B %d; %d target inodes seen, %d open records of A's path", inos[0], inos[1], len(targets), len(opens))
	if got := perA(); got != opened {
		t.Errorf("%d records for task A's comm inode, want %d (one per completed open, the pin included)", got, opened)
	}
	for k, ts := range targets {
		for _, p := range ts {
			if k[1] == inos[0] && p.TGID != want[0] {
				t.Errorf("record %+v resolves to tgid %d, but the inode is task A's (%d)", p, p.TGID, want[0])
			}
			if k[1] == inos[1] && p.TGID != want[1] {
				t.Errorf("record %+v resolves to tgid %d, but the inode is task B's (%d)", p, p.TGID, want[1])
			}
		}
	}
	replaced, unidentified, identified := 0, 0, 0
	for _, o := range opens {
		if o.Ino == 0 {
			// The descriptor was closed or replaced by nothing before the return
			// probe read it: the open record names no inode, so no target joins it
			// and a reader places nothing on it.
			unidentified++
			continue
		}
		if len(targets[[2]uint64{o.Dev, o.Ino}]) == 0 {
			t.Fatalf("open record of %s names dev %d ino %d, which has no target record", o.Path, o.Dev, o.Ino)
		}
		if o.Ino == inos[1] {
			replaced++
			t.Errorf("open record of %s names task B's inode %d: the descriptor was replaced after the kernel opened task A's file, and the record must name neither", o.Path, o.Ino)
		}
		if o.Ino == inos[0] {
			identified++
		}
	}
	// A positive control: with the hammer stopped the last open of A is recorded
	// whole, so the loop above did not pass on an empty or all-zero list.
	if identified == 0 {
		t.Errorf("%d open records of A's path, %d naming A's inode: none identifies the file", len(opens), identified)
	}
	t.Logf("%d opens of task A's file; %d open records named task B's inode (descriptor replaced before the return probe, want 0), %d named no inode", opened, replaced, unidentified)
}
