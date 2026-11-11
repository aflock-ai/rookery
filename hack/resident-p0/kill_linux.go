// Copyright 2026 The Rookery Contributors
// SPDX-License-Identifier: Apache-2.0

package main

// Item (d): SIGKILL of a multi-threaded process holding ~17 fentry/fexit
// trampoline links, mid-run, with and without pins, inside and outside a pid
// namespace where it is the namespace's init. The unpinned pid-namespace case
// is the control: it is the openpacketcore-sdk#1236 shape the design cites, run
// last because on an affected kernel it wedges RCU Tasks for the whole VM.

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// cmdDHelper loads and attaches the session object with extras, optionally
// pins it, writes the ready file, then keeps 8 threads busy until killed.
// With -gc-stress it also forces a collection every 10 ms, so a link the
// process has stopped referencing is finalized (closed) before the kill
// rather than by luck.
func cmdDHelper(args []string) error {
	fs := flag.NewFlagSet("dhelper", flag.ExitOnError)
	dir := fs.String("dir", "", "pin dir (empty: hold by fd only)")
	readyPath := fs.String("ready", "", "ready file")
	gcStress := fs.Bool("gc-stress", false, "force a GC every 10ms")
	_ = fs.Parse(args)
	return dHelperRun(*dir, *readyPath, *gcStress, nil)
}

// dHelperRun returns only when stop is closed; a nil stop blocks until the
// process is killed, which is how (d) uses it.
func dHelperRun(dir, readyPath string, gcStress bool, stop <-chan struct{}) error {
	l, err := loadSession(true)
	if err != nil {
		return err
	}
	if dir != "" {
		if err := l.pin(dir); err != nil {
			return err
		}
	}
	if err := writeJSON(readyPath, l.ready()); err != nil {
		return err
	}
	stopped := func() bool {
		select {
		case <-stop:
			return true
		default:
			return false
		}
	}
	for i := 0; i < 8; i++ {
		go func() {
			runtime.LockOSThread()
			for !stopped() {
				if f, err := os.Open("/etc/hostname"); err == nil {
					f.Close()
				}
			}
		}()
	}
	if gcStress {
		go func() {
			for !stopped() {
				runtime.GC()
				time.Sleep(10 * time.Millisecond)
			}
		}()
	}
	<-stop
	// The links live only in l. Without this, l is unreachable once the
	// ready file is written, and cilium's fd finalizers can close every
	// program and link while the process still runs: an unpinned case then
	// SIGKILLs a process that no longer holds the links it is meant to
	// release (Codex, #17441).
	runtime.KeepAlive(l)
	l.close()
	return nil
}

// cmdDAdopt is the restarted helper: it adopts the pins, checks the ids
// against the dead helper's, then does the orderly stop (unpin, close).
func cmdDAdopt(args []string) error {
	fs := flag.NewFlagSet("dadopt", flag.ExitOnError)
	dir := fs.String("dir", "", "pin dir")
	readyPath := fs.String("ready", "", "dead helper's ready file")
	out := fs.String("out", "", "output")
	_ = fs.Parse(args)
	var want helperReady
	if err := readJSON(*readyPath, &want); err != nil {
		return err
	}
	res := map[string]any{}
	adopted, mismatched := 0, []string{}
	var links []link.Link
	start := time.Now()
	for n, id := range want.LinkIDs {
		lk, err := link.LoadPinnedLink(filepath.Join(*dir, "link_"+n), nil)
		if err != nil {
			mismatched = append(mismatched, n+": "+err.Error())
			continue
		}
		info, err := lk.Info()
		if err != nil || uint32(info.ID) != id || uint32(info.Program) != want.ProgIDs[n] {
			mismatched = append(mismatched, fmt.Sprintf("%s: id %v prog %v want %d/%d", n, infoID(info), infoProg(info), id, want.ProgIDs[n]))
		} else {
			adopted++
		}
		links = append(links, lk)
	}
	cfg, err := ebpf.LoadPinnedMap(filepath.Join(*dir, "map_session_cfg"), nil)
	if err == nil {
		v := make([]byte, cfgValueSize)
		if cfg.Lookup(uint32(0), &v) == nil {
			res["session_cfg0_root_tgid"] = binary.LittleEndian.Uint32(v)
		}
		cfg.Close()
	}
	res["adopt_ms"] = time.Since(start).Milliseconds()
	res["links_expected"] = len(want.LinkIDs)
	res["links_adopted_same_ids"] = adopted
	res["adopt_problems"] = mismatched
	// Orderly stop from a live task in the initial pid namespace.
	t := time.Now()
	for _, lk := range links {
		_ = lk.Unpin()
		_ = lk.Close()
	}
	ents, _ := os.ReadDir(*dir)
	for _, e := range ents {
		_ = os.Remove(filepath.Join(*dir, e.Name()))
	}
	_ = os.Remove(*dir)
	res["orderly_stop_ms"] = time.Since(t).Milliseconds()
	return writeJSON(*out, res)
}

func infoID(i *link.Info) any {
	if i == nil {
		return nil
	}
	return i.ID
}

func infoProg(i *link.Info) any {
	if i == nil {
		return nil
	}
	return i.Program
}

// cmdRCUProbe creates and destroys one trampoline. Destroying waits for an
// RCU Tasks grace period, so a wedged RCU Tasks makes this hang.
func cmdRCUProbe(_ []string) error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return err
	}
	p, err := ebpf.NewProgram(tracingSpec("p0_rcuprobe", ebpf.AttachTraceFEntry, "vfs_statx", noopProg()))
	if err != nil {
		p, err = ebpf.NewProgram(tracingSpec("p0_rcuprobe", ebpf.AttachTraceFEntry, "vfs_getattr", noopProg()))
		if err != nil {
			return err
		}
	}
	l, err := link.AttachTracing(link.TracingOptions{Program: p})
	if err != nil {
		return err
	}
	if err := l.Close(); err != nil {
		return err
	}
	return p.Close()
}

type dCase struct {
	Name   string
	Pidns  bool
	Pinned bool
}

type dResult struct {
	Case                string         `json:"case"`
	HelperPid           int            `json:"helper_global_pid"`
	HelperNsPid         int            `json:"helper_pid_in_its_ns"`
	Links               int            `json:"links_attached"`
	EventsBeforeKill    int            `json:"events_before_kill"`
	LinksLiveBeforeKill int            `json:"links_live_before_kill"`
	ReapMs              int64          `json:"reap_ms"`
	Reaped              bool           `json:"reaped_within_bound"`
	Bound               string         `json:"reap_bound"`
	StuckStacks         string         `json:"stuck_stacks,omitempty"`
	PinsAfterKill       int            `json:"pins_after_kill"`
	LinksLiveAfter      int            `json:"links_still_attached_after_kill"`
	EventsAfterKill     int            `json:"events_after_kill"`
	RCUProbeAfterKill   string         `json:"rcu_tasks_probe_after_kill"`
	Adopt               map[string]any `json:"adopt,omitempty"`
	RCUProbeAfterStop   string         `json:"rcu_tasks_probe_after_stop,omitempty"`
	LinksLeft           int            `json:"p0_links_left_after_stop"`
	DStateTasks         []string       `json:"d_state_tasks"`
	HungTaskDmesg       []string       `json:"hung_task_dmesg"`
	Error               string         `json:"error,omitempty"`
	Wedged              bool           `json:"wedged"`
}

func runDCase(self, outdir string, c dCase) dResult {
	r := dResult{Case: c.Name, Bound: "60s"}
	dir := ""
	if c.Pinned {
		dir = "/sys/fs/bpf/p0d-" + c.Name
	}
	ready := filepath.Join(outdir, "d-"+c.Name+"-ready.json")
	argv := []string{self, "dhelper", "-gc-stress", "-ready", ready}
	if dir != "" {
		argv = append(argv, "-dir", dir)
	}
	if c.Pidns {
		argv = append([]string{"unshare", "--pid", "--fork", "--mount-proc"}, argv...)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	logf, _ := os.Create(filepath.Join(outdir, "d-"+c.Name+"-helper.log"))
	cmd.Stdout, cmd.Stderr = logf, logf
	p, err := startProc(cmd)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	if !waitFile(ready, 120*time.Second, p.done) {
		r.Error = "helper never became ready (exited: " + p.exited() + ")"
		_ = cmd.Process.Kill()
		return r
	}
	var hr helperReady
	_ = readJSON(ready, &hr)
	r.Links, r.HelperNsPid = len(hr.LinkIDs), hr.Pid
	r.HelperPid = cmd.Process.Pid
	if c.Pidns {
		r.HelperPid = firstChild(cmd.Process.Pid)
	}
	// Point slot 0 at this process and count its opens in the ring.
	cfgM, err := ebpf.NewMapFromID(ebpf.MapID(hr.MapIDs["session_cfg"]))
	if err != nil {
		r.Error = "cfg map: " + err.Error()
		return r
	}
	v := make([]byte, cfgValueSize)
	binary.LittleEndian.PutUint32(v, uint32(os.Getpid()))
	_ = cfgM.Put(uint32(0), v)
	cfgM.Close()
	ringM, err := ebpf.NewMapFromID(ebpf.MapID(hr.RingID))
	if err != nil {
		r.Error = "ring map: " + err.Error()
		return r
	}
	rg, err := openRing(ringM.FD(), sessionRingSz)
	if err != nil {
		r.Error = "ring mmap: " + err.Error()
		return r
	}
	r.EventsBeforeKill = countOwnOpens(rg, 100)
	// Every link must still be attached at the instant of the kill, or an
	// unpinned case measures a release that already happened (Codex, #17441).
	r.LinksLiveBeforeKill = countLiveLinks(hr)

	_ = syscall.Kill(r.HelperPid, syscall.SIGKILL)
	t0 := time.Now()
	select {
	case <-p.done:
		r.Reaped, r.ReapMs = true, time.Since(t0).Milliseconds()
	case <-time.After(60 * time.Second):
		r.ReapMs = time.Since(t0).Milliseconds()
		r.StuckStacks = stacksOf(r.HelperPid)
	}
	if dir != "" {
		ents, _ := os.ReadDir(dir)
		r.PinsAfterKill = len(ents)
	}
	r.LinksLiveAfter = countLiveLinks(hr)
	r.EventsAfterKill = countOwnOpens(rg, 100)
	r.RCUProbeAfterKill = runBounded(self, 60*time.Second, "rcuprobe")
	if !r.Reaped || strings.HasPrefix(r.RCUProbeAfterKill, "TIMEOUT") {
		r.Wedged = true
	}
	if c.Pinned && !r.Wedged {
		adoptOut := filepath.Join(outdir, "d-"+c.Name+"-adopt.json")
		res := runBounded(self, 120*time.Second, "dadopt", "-dir", dir, "-ready", ready, "-out", adoptOut)
		var a map[string]any
		if readJSON(adoptOut, &a) == nil {
			r.Adopt = a
		} else {
			r.Adopt = map[string]any{"result": res}
		}
		r.RCUProbeAfterStop = runBounded(self, 60*time.Second, "rcuprobe")
		if strings.HasPrefix(r.RCUProbeAfterStop, "TIMEOUT") {
			r.Wedged = true
		}
		r.LinksLeft = countLiveLinks(hr)
	}
	rg.close()
	ringM.Close()
	r.DStateTasks = dStateTasks()
	r.HungTaskDmesg = hungDmesg()
	return r
}

// proc is a started child whose exit is signalled by closing done, so any
// number of waiters can observe it. A value sent on a channel can be taken by
// one receiver only; waitFile taking it left the caller's later receive
// blocked forever when a helper died before it was ready (Codex, #17441).
type proc struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error // valid after done is closed
}

func startProc(cmd *exec.Cmd) (*proc, error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &proc{cmd: cmd, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

// exited reports the exit error if the child is gone, or "running".
func (p *proc) exited() string {
	select {
	case <-p.done:
		return fmt.Sprint(p.err)
	default:
		return "running"
	}
}

func waitFile(path string, d time.Duration, done <-chan struct{}) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if st, err := os.Stat(path); err == nil && st.Size() > 0 {
			return true
		}
		select {
		case <-done:
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
	return false
}

func firstChild(pid int) int {
	tasks, _ := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	for _, t := range tasks {
		b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/children", pid, t.Name()))
		if f := strings.Fields(string(b)); len(f) > 0 {
			c, _ := strconv.Atoi(f[0])
			return c
		}
	}
	return pid
}

func countOwnOpens(rg *ring, n int) int {
	rg.consume(nil)
	for i := 0; i < n; i++ {
		if f, err := os.Open("/etc/hostname"); err == nil {
			f.Close()
		}
	}
	own := 0
	rg.consume(func(b []byte) {
		if binary.LittleEndian.Uint32(b) == uint32(os.Getpid()) {
			own++
		}
	})
	return own
}

func countLiveLinks(hr helperReady) int {
	n := 0
	for _, id := range hr.LinkIDs {
		if l, err := link.NewFromID(link.ID(id)); err == nil {
			n++
			l.Close()
		}
	}
	return n
}

func stacksOf(pid int) string {
	var b strings.Builder
	st, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	b.WriteString("stat: " + string(st) + "\n")
	tasks, _ := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	for _, t := range tasks {
		s, _ := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/stack", pid, t.Name()))
		b.WriteString("task " + t.Name() + ":\n" + string(s))
	}
	return b.String()
}

// runBounded runs this binary with args and returns "ok", "exit: ..." or
// "TIMEOUT after ...". On timeout it leaves the child (it is unkillable if
// it is in the RCU Tasks wait) and returns its kernel stack.
func runBounded(self string, d time.Duration, args ...string) string {
	cmd := exec.Command(self, args...)
	outb := &strings.Builder{}
	cmd.Stdout, cmd.Stderr = outb, outb
	t := time.Now()
	if err := cmd.Start(); err != nil {
		return "start: " + err.Error()
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Sprintf("exit: %v (%dms) %s", err, time.Since(t).Milliseconds(), firstLine(outb.String()))
		}
		return fmt.Sprintf("ok (%dms)", time.Since(t).Milliseconds())
	case <-time.After(d):
		_ = cmd.Process.Kill()
		return fmt.Sprintf("TIMEOUT after %s; stack: %s", d, stacksOf(cmd.Process.Pid))
	}
}

func dStateTasks() []string {
	var out []string
	procs, _ := os.ReadDir("/proc")
	for _, p := range procs {
		if _, err := strconv.Atoi(p.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + p.Name() + "/stat")
		if err != nil {
			continue
		}
		s := string(b)
		i := strings.LastIndexByte(s, ')')
		if i > 0 && i+2 < len(s) && s[i+2] == 'D' {
			out = append(out, s[:i+1])
		}
	}
	return out
}

func hungDmesg() []string {
	b, err := exec.Command("dmesg").Output()
	if err != nil {
		return []string{"dmesg: " + err.Error()}
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "blocked for more than") || strings.Contains(l, "rcu_tasks") || strings.Contains(l, "hung_task") {
			out = append(out, l)
		}
	}
	return out
}
