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

//go:build linux

package commandrun

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/aflock-ai/rookery/attestation/filecap"
	"golang.org/x/sys/unix"
)

// dropTracedPrivileges decides and applies the traced build's privileges
// when cilock traces it, and returns the signed record of what was applied
// (_meta.host.tracee). It runs immediately before c.Start().
//
// The tracer holds CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN and CAP_SYS_PTRACE.
// A build that inherited them could unload or blind the eBPF programs,
// attach to cilock, or write its memory, which is the boundary the trace
// exists to draw. As root without SUDO_UID (every container: docker
// --privileged, --cap-add, a Kubernetes pod) the SUDO_UID drop never fired,
// so the build ran as uid 0 with the container's whole capability set.
//
//   - CILOCK_TRACEE_USER=<uid>:<gid> starts the build as that uid and gid with
//     no supplementary groups. It needs cilock to run as root.
//   - CILOCK_TRACEE_USER=inherit keeps cilock's root and capabilities for the
//     build, and the record says "inherited" so a policy can refuse it.
//   - Root under sudo with a non-zero SUDO_UID keeps the existing drop
//     (applyTraceePrivilegeDrop): the invoker's uid and gid, setpriv
//     --no-new-privs when setpriv is on PATH. The thread is hardened too.
//   - Any other root: the build keeps uid 0, which a container build usually
//     needs to write its own tree, and execs with no capabilities.
//   - Not root, holding capabilities that are not file capabilities (a
//     parent's ambient or inheritable set, systemd AmbientCapabilities=):
//     the build keeps the uid and the thread is hardened as for root, since
//     the ambient set survives a non-root exec (#25179). Without CAP_SETPCAP
//     the bounding set stays full and the drop refuses.
//   - Not root and holding nothing: nothing changes.
//
// The drop is not a setpriv wrapper. Rewriting c.Path would make the first
// exec setpriv's and turn every container build's program record into
// exec-target-changed (program_record.go), and setpriv searches PATH a second
// time (docs/design/command-program-pinning.md 3.3, lane P0, rejected the
// wrapper for that reason). Instead the calling goroutine is locked to its
// thread for good, and that thread drops its capability bounding set, its
// inheritable and ambient sets, and sets no_new_privs. All four are per
// thread and inherited by a child cloned from it, and Go forks on the calling
// thread. The thread keeps its effective and permitted sets, so the setns
// back out of the build mount namespace and the ptrace requests it serves
// after the fork still work. At the build's execve the kernel recomputes its
// capabilities: for uid 0 the permitted set becomes (inheritable & file
// inheritable) | (file permitted & bounding) | ambient, and with all three
// empty that is empty. no_new_privs refuses setuid, setgid and file
// capabilities on every later exec. Because none of it can be undone, the
// goroutine never unlocks, and the Go runtime ends the thread when the
// attestor's goroutine returns (runtime.LockOSThread). A thread the runtime
// starts later comes from its template thread, never from this one.
//
// The values recorded for the two dropping cases are read back from the
// thread after the drop, and the drop is refused unless the read-back shows
// what the build needs: an error here stops the run before anything starts.
func (r *CommandRun) dropTracedPrivileges(c *exec.Cmd) error {
	euid, uid, gid := traceeIDs()
	rec, err := dropTracedPrivilegesWith(c, traceeHost{
		euid:     euid,
		uid:      uid,
		gid:      gid,
		fileCaps: filecap.Active(),
		held:     heldCaps(),
		getenv:   os.Getenv,
		harden:   traceeHarden,
		sudoDrop: applyTraceePrivilegeDrop,
	})
	r.tracee = rec
	return err
}

// recordTraceeExec reads the started build's own capability sets into
// _meta.host.tracee.exec. c.Start() returns only after the child's execve,
// so this is what the build runs with, not what it was forked with. A build
// that already exited leaves exec absent and the reason in unreadable.
func (r *CommandRun) recordTraceeExec(pid int) {
	if r.tracee == nil || r.tracee.Drop == TraceeDropNone || r.tracee.Drop == TraceeDropInherited {
		return
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	var s filecap.Sets
	if err == nil {
		s, err = filecap.ParseStatus(string(b))
	}
	if err != nil {
		r.traceeExecUnreadable = err.Error()
		return
	}
	r.tracee.Exec = &V02HostTraceeExec{
		CapPermitted: capList(s.Permitted), CapEffective: capList(s.Effective),
		CapInheritable: capList(s.Inheritable), CapAmbient: capList(s.Ambient),
		CapBounding: capList(s.Bounding), NoNewPrivs: &s.NoNewPrivs,
	}
}

// heldCaps is the union of the calling thread's permitted, effective,
// inheritable and ambient sets. An unreadable status counts as holding
// everything, so the drop runs and its read-back decides.
func heldCaps() uint64 {
	b, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		return ^uint64(0)
	}
	s, err := filecap.ParseStatus(string(b))
	if err != nil {
		return ^uint64(0)
	}
	return s.Permitted | s.Effective | s.Inheritable | s.Ambient
}

// traceeHarden is hardenForkThread; a test of a simulated file-capability
// run, whose real thread was never dropped, reads the simulation instead.
var traceeHarden = hardenForkThread

// traceeIDs is cilock's effective uid, real uid and real gid, which pick the
// drop. A variable for tests that simulate file capabilities (filecap.Simulate)
// on a root host: a file-capability run is a non-root one, and the simulated
// sets alone would otherwise meet the root drops.
var traceeIDs = func() (euid, uid, gid int) { return os.Geteuid(), os.Getuid(), os.Getgid() }

// traceeUserEnv is the explicit override of the traced build's user.
const traceeUserEnv = "CILOCK_TRACEE_USER"

// traceeUserInherit is the CILOCK_TRACEE_USER value that keeps the build
// privileged.
const traceeUserInherit = "inherit"

// traceeHost is what dropTracedPrivilegesWith reads and calls, so a test can
// run every branch as any user.
type traceeHost struct {
	euid, uid, gid int
	// fileCaps: cilock was exec'd from file capabilities (filecap.Active).
	fileCaps bool
	// held is every capability the calling thread holds or could pass on
	// at an exec: permitted, effective, inheritable and ambient (heldCaps).
	held     uint64
	getenv   func(string) string
	harden   func() (threadPrivs, error)
	sudoDrop func(*exec.Cmd)
}

func dropTracedPrivilegesWith(c *exec.Cmd, h traceeHost) (*V02HostTracee, error) {
	if c.SysProcAttr == nil {
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	if v := h.getenv(traceeUserEnv); v != "" {
		if v == traceeUserInherit {
			fmt.Fprintf(os.Stderr, "cilock-trace: %s=%s: the build keeps cilock's uid and capabilities; "+
				"recorded as _meta.host.tracee.drop %q\n", traceeUserEnv, v, TraceeDropInherited)
			return &V02HostTracee{Drop: TraceeDropInherited, UID: u32(h.euid), GID: u32(h.gid)}, nil
		}
		uid, gid, err := parseTraceeUser(v)
		if err != nil {
			return nil, err
		}
		if h.euid != 0 {
			return nil, fmt.Errorf("%s=%s needs cilock to run as root (it runs as uid %d); unset it to trace as this user",
				traceeUserEnv, v, h.euid)
		}
		c.SysProcAttr.Credential = &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}}
		c.SysProcAttr.AmbientCaps = nil
		if uid != 0 {
			setTraceeIdentityEnv(c, uid)
		}
		return hardenedRecord(TraceeDropUser, uid, gid, h.harden)
	}
	if h.fileCaps && h.euid != 0 {
		// The build keeps the invoking uid. Stage 1 already emptied the
		// bounding, inheritable and ambient sets of the thread it forks
		// from (fileCapDrop); the read-back here is of that thread.
		return hardenedRecord(TraceeDropFileCap, uint32(h.uid), uint32(h.gid), h.harden) //nolint:gosec // G115: ids the kernel handed back
	}
	if h.euid != 0 && h.held != 0 {
		// Capabilities a parent gave a non-root cilock (systemd
		// AmbientCapabilities=, setpriv or capsh --ambient-caps): the ambient
		// set survives a non-root exec, so without this drop the build held
		// every one of them (#25179). The thread keeps its own effective set
		// for the tracer.
		rec, err := hardenedRecord(TraceeDropAmbient, uint32(h.uid), uint32(h.gid), h.harden) //nolint:gosec // G115: ids the kernel handed back
		if err != nil {
			return nil, fmt.Errorf("%w (cilock runs as uid %d with capabilities its parent gave it, such as systemd "+
				"AmbientCapabilities=: add CAP_SETPCAP to them, or install the capabilities on the binary with setcap <set>=p instead)",
				err, h.uid)
		}
		return rec, nil
	}
	if h.euid != 0 {
		return &V02HostTracee{Drop: TraceeDropNone, UID: u32(h.uid), GID: u32(h.gid)}, nil
	}
	if sudoUID, sudoGID, ok := sudoInvoker(h.getenv); ok && c.SysProcAttr.Credential == nil {
		h.sudoDrop(c)
		if cred := c.SysProcAttr.Credential; cred != nil && cred.Uid == sudoUID && cred.Gid == sudoGID {
			// The thread is hardened as for the other drops: a setuid alone
			// leaves the bounding set full and keeps the permitted set when
			// SECBIT_NO_SETUID_FIXUP or SECBIT_KEEP_CAPS is inherited, and
			// setpriv may be absent (hardenedRecord).
			return hardenedRecord(TraceeDropSudo, cred.Uid, cred.Gid, h.harden)
		}
		return nil, fmt.Errorf("tracee privilege drop: SUDO_UID=%d SUDO_GID=%d was not applied to the build", sudoUID, sudoGID)
	}
	var uid, gid uint32
	if cred := c.SysProcAttr.Credential; cred != nil {
		uid, gid = cred.Uid, cred.Gid
	} else if h.gid >= 0 {
		gid = uint32(h.gid) //nolint:gosec // G115: a gid is a uint32 the kernel handed back
	}
	return hardenedRecord(TraceeDropRootCapless, uid, gid, h.harden)
}

// traceeIdentityVars are the variables that name the user a process runs as.
var traceeIdentityVars = []string{"HOME", "USER", "LOGNAME"}

// setTraceeIdentityEnv points HOME, USER and LOGNAME at uid's passwd entry,
// for a build started as another user than cilock. Left at root's, HOME sends
// the build's caches to /root, which it cannot write (mkdir /root/.cache:
// permission denied), or, where it can, into root's own files. A uid with no
// passwd entry gets none of the three rather than root's: an unset HOME fails
// loudly where a wrong one does not.
func setTraceeIdentityEnv(c *exec.Cmd, uid uint32) {
	env := c.Env
	if env == nil {
		env = c.Environ()
	}
	kept := make([]string, 0, len(env)+len(traceeIdentityVars))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if !slices.Contains(traceeIdentityVars, k) {
			kept = append(kept, kv)
		}
	}
	if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
		kept = append(kept, "HOME="+u.HomeDir, "USER="+u.Username, "LOGNAME="+u.Username)
	}
	c.Env = kept
}

// sudoInvoker is the sudo invoker the existing drop downgrades to. Root, an
// unparsable value, or a missing one is no invoker: the build then takes the
// root rule, never a privileged start.
func sudoInvoker(getenv func(string) string) (uint32, uint32, bool) {
	u, errU := strconv.ParseUint(getenv("SUDO_UID"), 10, 32)
	g, errG := strconv.ParseUint(getenv("SUDO_GID"), 10, 32)
	if errU != nil || errG != nil || u == 0 {
		return 0, 0, false
	}
	return uint32(u), uint32(g), true
}

// parseTraceeUser reads CILOCK_TRACEE_USER: two decimal ids, uid:gid. A name
// is refused rather than looked up, since the lookup would read the build's
// own /etc/passwd.
func parseTraceeUser(v string) (uint32, uint32, error) {
	us, gs, ok := strings.Cut(v, ":")
	uid, errU := strconv.ParseUint(us, 10, 32)
	gid, errG := strconv.ParseUint(gs, 10, 32)
	if !ok || errU != nil || errG != nil || uid == 1<<32-1 || gid == 1<<32-1 {
		return 0, 0, fmt.Errorf("%s=%q: want <uid>:<gid> as decimal numbers (for example 1000:1000), or %q",
			traceeUserEnv, v, traceeUserInherit)
	}
	return uint32(uid), uint32(gid), nil
}

// hardenedRecord hardens the forking thread and refuses unless the read-back
// shows every set a build's execve draws capabilities from is empty, for any
// uid. At execve the new permitted set is (inheritable & file inheritable) |
// (file permitted & bounding) | ambient, so with all three empty no exec can
// grant one, whatever the uid and whatever the securebits. The bounding set
// is required for a non-zero uid too: SECBIT_NO_SETUID_FIXUP or
// SECBIT_KEEP_CAPS keeps the permitted set across the setuid, and
// no_new_privs only intersects an exec's gain with that kept set, so a
// file-capability program would keep what the bounding set still allows.
func hardenedRecord(drop string, uid, gid uint32, harden func() (threadPrivs, error)) (*V02HostTracee, error) {
	p, err := harden()
	rec := &V02HostTracee{
		Drop: drop, UID: &uid, GID: &gid,
		CapBounding: capList(p.bounding), CapInheritable: capList(p.inheritable), CapAmbient: capList(p.ambient),
		NoNewPrivs: &p.noNewPrivs,
	}
	short := []string{}
	if !p.read {
		short = append(short, "the thread's capability sets could not be read back")
	} else {
		if !p.noNewPrivs {
			short = append(short, "no_new_privs is not set")
		}
		if p.inheritable != 0 {
			short = append(short, fmt.Sprintf("inheritable set is %#x", p.inheritable))
		}
		if p.ambient != 0 {
			short = append(short, fmt.Sprintf("ambient set is %#x", p.ambient))
		}
		if p.bounding != 0 {
			short = append(short, fmt.Sprintf("bounding set is %#x (dropping it needs CAP_SETPCAP)", p.bounding))
		}
	}
	if len(short) == 0 {
		return rec, nil
	}
	reason := strings.Join(short, "; ")
	if err != nil {
		reason += ": " + err.Error()
	}
	return nil, fmt.Errorf("tracee privilege drop refused: %s. The build would start with privileges that reach the tracer; "+
		"set %s=<uid>:<gid> to run it as another user, or %s=%s to keep them and have the trace record it",
		reason, traceeUserEnv, traceeUserEnv, traceeUserInherit)
}

func u32(v int) *uint32 {
	if v < 0 {
		return nil
	}
	x := uint32(v) //nolint:gosec // G115: a uid or gid is a uint32 the kernel handed back
	return &x
}

func capList(mask uint64) *[]string {
	out := capMaskNames(mask)
	return &out
}

// threadPrivs is the forking thread's state read back after the drop.
type threadPrivs struct {
	read                           bool
	bounding, inheritable, ambient uint64
	noNewPrivs                     bool
}

// hardenForkThread locks the calling goroutine to its thread for good and
// drops what the build would otherwise inherit from it (see
// dropTracedPrivileges). Each step's error is kept, but the verdict is the
// read-back: a kernel that refused a step shows it there.
func hardenForkThread() (threadPrivs, error) {
	// Never unlocked: none of this can be restored, so the thread must die
	// with the goroutine instead of returning to the scheduler.
	runtime.LockOSThread()
	var errs []error
	for capability := 0; capability <= capLastCap(); capability++ {
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(capability), 0, 0, 0); err != nil && !errors.Is(err, unix.EINVAL) {
			errs = append(errs, fmt.Errorf("drop %s from the bounding set: %w", capName(capability), err))
		}
	}
	// EINVAL: a kernel before 4.3 has no ambient set to clear.
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil && !errors.Is(err, unix.EINVAL) {
		errs = append(errs, fmt.Errorf("clear the ambient set: %w", err))
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		errs = append(errs, fmt.Errorf("capget: %w", err))
	} else {
		data[0].Inheritable, data[1].Inheritable = 0, 0
		if err := unix.Capset(&hdr, &data[0]); err != nil {
			errs = append(errs, fmt.Errorf("clear the inheritable set: %w", err))
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		errs = append(errs, fmt.Errorf("set no_new_privs: %w", err))
	}
	p, err := readThreadPrivs("/proc/thread-self/status")
	if err != nil {
		errs = append(errs, err)
	}
	return p, errors.Join(errs...)
}

// capLastCap is the kernel's highest capability number, 63 when unreadable:
// a drop past the last one returns EINVAL, which is ignored.
func capLastCap() int {
	b, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil {
		return 63
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n < 0 || n > 63 {
		return 63
	}
	return n
}

// readThreadPrivs reads CapBnd, CapInh, CapAmb and NoNewPrivs from a /proc
// status file. read is true only when all four were there and parsed.
func readThreadPrivs(path string) (threadPrivs, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: a fixed /proc path
	if err != nil {
		return threadPrivs{}, fmt.Errorf("read back %s: %w", path, err)
	}
	return parseThreadPrivs(string(b))
}

func parseThreadPrivs(status string) (threadPrivs, error) {
	var p threadPrivs
	seen := map[string]bool{}
	for _, line := range strings.Split(status, "\n") {
		key, val, _ := strings.Cut(line, ":")
		val = strings.TrimSpace(val)
		var dst *uint64
		switch key {
		case "CapBnd":
			dst = &p.bounding
		case "CapInh":
			dst = &p.inheritable
		case "CapAmb":
			dst = &p.ambient
		case "NoNewPrivs":
			n, err := strconv.Atoi(val)
			if err != nil {
				return threadPrivs{}, fmt.Errorf("read back NoNewPrivs %q: %w", val, err)
			}
			p.noNewPrivs = n != 0
			seen[key] = true
			continue
		default:
			continue
		}
		v, err := strconv.ParseUint(val, 16, 64)
		if err != nil {
			return threadPrivs{}, fmt.Errorf("read back %s %q: %w", key, val, err)
		}
		*dst = v
		seen[key] = true
	}
	for _, k := range []string{"CapBnd", "CapInh", "CapAmb", "NoNewPrivs"} {
		if !seen[k] {
			return threadPrivs{}, fmt.Errorf("read back the thread's status: no %s line", k)
		}
	}
	p.read = true
	return p, nil
}
