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
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/log"
	"golang.org/x/sys/unix"
)

// Set-id uid/gid map helpers under the ptrace tracer (#17182).
//
// Rootless buildah, podman and unshare --map-auto write a user namespace's
// id maps through the set-uid helpers newuidmap and newgidmap. The kernel
// does not honour a set-id bit (or file capability) on an exec by a ptraced
// task whose tracer lacks CAP_SYS_PTRACE (LSM_UNSAFE_PTRACE in
// cap_bprm_creds_from_file), so under an unprivileged tracer the helper runs
// with the caller's credentials, the map write fails, and the build dies.
//
// The tracer BROKERS the exec. It never detaches from or releases the task.
// At the execve entry stop of a task whose target is the distribution's
// helper, the tracer copies argv once from the task's memory, validates it
// (the helper's name, a pid, then triples of non-negative integers), and
// runs the helper itself: cilock is not traced, so the kernel honours the
// set-id bit. The program it runs is one it found and verified on its own, at
// a fixed path (setIDHelperDirs), and it execs that verified descriptor, so
// nothing in the task's memory names what runs. The helper gets the task's
// stdin, stdout and stderr (pidfd_getfd), so its messages reach the build's
// log. The task's syscall is then rewritten to exit_group(status): the task
// ends exactly as it would have after exec'ing the helper, and it runs
// nothing in between. A pathname another task rewrites after the tracer's
// read, an envp the kernel would fault on, any exec failure: none of them
// matter, because the task's own exec never runs.
//
// The record files the helper as the task's exec (program, verified file
// digest, argv) with a setid-helper-brokered event; what the helper did
// itself (its opens, its writes to /proc) ran outside the trace and is
// counted in descendants-unobserved (diagnostics.ptraceSetIdBrokered).
var setIDHelperNames = map[string]bool{"newuidmap": true, "newgidmap": true}

// setIDHelperDirs are the only directories a brokered helper is run from,
// in order. The task's own path only selects the helper: it must name the
// same file (device and inode) as the verified one.
var setIDHelperDirs = []string{"/usr/bin", "/usr/sbin"}

// setIDHelperTimeout bounds a brokered helper. The tracer waits for it with
// every tracee stopped where it is; newuidmap takes milliseconds.
const setIDHelperTimeout = 30 * time.Second

// setIDHelperStartFailed is the status a task exits with when the verified
// helper could not be run, as a shell reports a command it could not exec.
const setIDHelperStartFailed = 127

// capSysPtrace is CAP_SYS_PTRACE's bit in CapEff.
const capSysPtrace = 19

// tracerHoldsSysPtrace reports whether cilock holds CAP_SYS_PTRACE, in which
// case the kernel honours a set-id exec under its trace and nothing is
// brokered. A status that cannot be read is answered "held": the tracer then
// traces the exec as before #17182. A variable for tests.
var tracerHoldsSysPtrace = sync.OnceValue(func() bool {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return true
	}
	v, ok := statusField(b, "CapEff")
	if !ok {
		return true
	}
	caps, err := strconv.ParseUint(v, 16, 64)
	if err != nil {
		return true
	}
	return caps&(1<<capSysPtrace) != 0
})

// statusField returns the value of a /proc/<pid>/status line, trimmed.
func statusField(status []byte, key string) (string, bool) {
	for _, line := range strings.Split(string(status), "\n") {
		if v, ok := strings.CutPrefix(line, key+":"); ok {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

// setIDFileFacts is what the fstat of the opened helper says.
type setIDFileFacts struct {
	uid        uint32
	mode       uint32 // st_mode
	nlink      uint64
	capability bool // a security.capability attribute is present
}

// setIDHelperRefusal says why path may NOT be run as a brokered helper, or
// "" when it may. lstat walks the named path's components; file describes
// the opened file itself. Every component a root-owned directory closed to
// group and others and no symlink, the file root-owned, closed, single-linked
// and set-id: no unprivileged build can create, replace, rename or hard-link
// such a file, so it is the distribution's helper.
func setIDHelperRefusal(path string, lstat func(string) (unix.Stat_t, error), file setIDFileFacts) string {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "not an absolute clean path"
	}
	if !setIDHelperNames[filepath.Base(path)] {
		return "not a uid/gid map helper"
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		st, err := lstat(dir)
		if err != nil {
			return "directory " + dir + " cannot be read: " + err.Error()
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return "directory " + dir + " is a symlink or not a directory"
		}
		if st.Uid != 0 || st.Mode&0o022 != 0 {
			return "directory " + dir + " is not root-owned and closed to group and others"
		}
		if dir == "/" {
			break
		}
	}
	st, err := lstat(path)
	if err != nil {
		return "file cannot be read: " + err.Error()
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || file.mode&unix.S_IFMT != unix.S_IFREG {
		return "not a regular file"
	}
	if file.uid != 0 || file.mode&0o022 != 0 {
		return "file is not root-owned and closed to group and others"
	}
	if file.nlink != 1 {
		return "file has more than one link"
	}
	if file.mode&(unix.S_ISUID|unix.S_ISGID) == 0 && !file.capability {
		return "file is not set-id and carries no capability"
	}
	return ""
}

func lstatT(path string) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Lstat(path, &st)
	return st, err
}

// setIDHelperArgMax bounds one argv element after argv[0]: a decimal pid or
// id fits in 10 bytes. argv[0], often the helper's full path, is bounded by
// PATH_MAX. setIDHelperArgsMax bounds the count: the name, the pid and the
// kernel's 340 extents of three.
const (
	setIDHelperArgMax  = 16
	setIDHelperArg0Max = 4096 // PATH_MAX
	setIDHelperArgsMax = 2 + 3*340
)

// setIDHelperArgvRefusal says why argv is not a helper invocation the
// broker runs, or "" when it is: argv[0] naming the helper, a positive pid,
// then one or more triples of non-negative 32-bit integers.
func setIDHelperArgvRefusal(name string, argv []string) string {
	if len(argv) < 5 || (len(argv)-2)%3 != 0 {
		return "argv is not <helper> <pid> followed by triples"
	}
	if filepath.Base(argv[0]) != name {
		return "argv[0] does not name " + name
	}
	if pid, ok := decimalUint32(argv[1]); !ok || pid == 0 {
		return "argv[1] is not a pid"
	}
	for _, a := range argv[2:] {
		if _, ok := decimalUint32(a); !ok {
			return "an extent is not a non-negative integer"
		}
	}
	return ""
}

// decimalUint32 parses s as digits only (no sign, space or prefix).
func decimalUint32(s string) (uint32, bool) {
	if s == "" || len(s) > 10 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, 32)
	return uint32(v), err == nil //nolint:gosec // G115: ParseUint bounded it to 32 bits
}

// readExecArgv copies an execve argv array out of the tracee once, bounded
// by setIDHelperArgsMax elements of setIDHelperArgMax bytes (argv[0]:
// setIDHelperArg0Max). ok is false for
// an array or element over a bound or unreadable: such an argv is never
// brokered.
func readExecArgv(pid int, addr uintptr) ([]string, bool) {
	if addr == 0 {
		return nil, false
	}
	ptrSize := int(unsafe.Sizeof(uintptr(0)))
	ptrs := make([]byte, (setIDHelperArgsMax+1)*ptrSize)
	n, err := unix.ProcessVMReadv(pid,
		[]unix.Iovec{{Base: &ptrs[0], Len: getNativeUint(len(ptrs))}},
		[]unix.RemoteIovec{{Base: addr, Len: len(ptrs)}}, 0)
	if err != nil {
		return nil, false
	}
	var args []string
	for off := 0; off+ptrSize <= n; off += ptrSize {
		var ptr uintptr
		if ptrSize == 8 {
			ptr = uintptr(binary.NativeEndian.Uint64(ptrs[off:]))
		} else {
			ptr = uintptr(binary.NativeEndian.Uint32(ptrs[off:]))
		}
		if ptr == 0 {
			return args, true
		}
		if len(args) == setIDHelperArgsMax {
			return nil, false
		}
		bound := setIDHelperArgMax
		if len(args) == 0 {
			bound = setIDHelperArg0Max
		}
		arg, ok := readCString(pid, ptr, bound)
		if !ok {
			return nil, false
		}
		args = append(args, arg)
	}
	return nil, false // no terminating NULL within the bound or the mapping
}

// readCString reads a NUL-terminated string of fewer than limit bytes.
func readCString(pid int, addr uintptr, limit int) (string, bool) {
	buf := make([]byte, limit)
	n, err := unix.ProcessVMReadv(pid,
		[]unix.Iovec{{Base: &buf[0], Len: getNativeUint(limit)}},
		[]unix.RemoteIovec{{Base: addr, Len: limit}}, 0)
	if err != nil {
		return "", false
	}
	end := strings.IndexByte(string(buf[:n]), 0)
	if end < 0 {
		return "", false
	}
	return string(buf[:end]), true
}

// procReader reads one task's procfs entries. who is a pid or "self"; rel is
// the path under /proc/<who>. A variable seam so the comparison is tested
// against a world the test builds field by field.
type procReader struct {
	file func(who, rel string) ([]byte, error)
	link func(who, rel string) (string, error)
}

// osProcReader reads the real procfs.
var osProcReader = procReader{
	file: func(who, rel string) ([]byte, error) {
		return os.ReadFile("/proc/" + who + "/" + rel) //nolint:gosec // G304: a task's procfs entry
	},
	link: func(who, rel string) (string, error) { return os.Readlink("/proc/" + who + "/" + rel) },
}

// setIDBrokerTaskRefusal says why the helper must not be run on pid's
// behalf, or "" when it may. cilock runs it with its own credentials, in its
// own namespaces, so those must be the task's: the helper then does exactly
// what the task's exec would have done had no tracer held it.
func setIDBrokerTaskRefusal(pid int) string {
	return setIDBrokerConfinementRefusal(osProcReader, pid)
}

// setIDBrokerNamespaces are the namespace links of /proc/<pid>/ns the task
// must share with the tracer. "time" is a 5.6 kernel's; absent from both
// sides it is not there.
var setIDBrokerNamespaces = []string{"mnt", "user", "pid", "net", "ipc", "uts", "cgroup", "time"}

// setIDBrokerSameFiles are the whole /proc/<pid> files that must read the
// same for the task and the tracer: the cgroup it is charged to and confined
// by, its execution domain, and its resource limits (limitsView).
var setIDBrokerSameFiles = []string{"cgroup", "personality", "limits"}

// setIDBrokerConfinementRefusal is the broker's admission: an ALLOW-list. The
// task is admitted only when everything that confines it reads the same as
// the tracer's own confinement, because the helper runs as the tracer, and
// a set-id exec the task made itself would have run under the task's. The
// set is, field by field: the status lines of setIDBrokerSameFields (ids,
// groups, the five capability sets, no_new_privs, seccomp mode and filter
// count, speculation controls), the root, the namespaces
// (setIDBrokerNamespaces), the files of setIDBrokerSameFiles, and the LSM
// attributes (setIDBrokerLSMAttrs). A field either side cannot read refuses;
// a field absent from both is one this kernel does not have only where the
// list says so. On top of equality the task must be a thread-group leader,
// have no_new_privs clear, and be neither root nor capable (#17286).
func setIDBrokerConfinementRefusal(r procReader, pid int) string {
	who := strconv.Itoa(pid)
	theirs, err := r.file(who, "status")
	if err != nil {
		return "status unreadable"
	}
	ours, err := r.file("self", "status")
	if err != nil {
		return "own status unreadable"
	}
	if why := setIDBrokerStatusRefusal(theirs, ours, pid); why != "" {
		return why
	}
	if root, err := r.link(who, "root"); err != nil || root != "/" {
		return "root differs from the tracer's"
	}
	if root, err := r.link("self", "root"); err != nil || root != "/" {
		return "root differs from the tracer's"
	}
	for _, ns := range setIDBrokerNamespaces {
		a, errA := r.link(who, "ns/"+ns)
		b, errB := r.link("self", "ns/"+ns)
		if ns == "time" && errA != nil && errB != nil && procAbsent(errA) && procAbsent(errB) {
			continue
		}
		if errA != nil || errB != nil || a != b {
			return ns + " namespace differs from the tracer's"
		}
	}
	for _, name := range setIDBrokerSameFiles {
		a, errA := r.file(who, name)
		b, errB := r.file("self", name)
		if errA != nil || errB != nil {
			return name + " unreadable"
		}
		if name == "limits" {
			a, b = limitsView(a), limitsView(b)
		}
		if !bytes.Equal(a, b) {
			return name + " differs from the tracer's"
		}
	}
	return setIDBrokerLSMRefusal(func(who, name string) (string, error) {
		raw, err := r.file(who, "attr/"+name)
		return string(raw), err
	}, who)
}

// limitsView is /proc/<pid>/limits as the comparison sees it: every limit's
// soft and hard value, except the soft open-files limit. A Go runtime lifts
// that one to the hard limit at start, so a task and the tracer differ on it
// with no difference in confinement.
func limitsView(raw []byte) []byte {
	var out []byte
	for i, line := range strings.Split(string(raw), "\n") {
		if i == 0 || len(line) < 26 {
			continue // the column header, blank
		}
		name, rest := strings.TrimSpace(line[:25]), strings.Fields(line[25:])
		if name == "Max open files" && len(rest) > 0 {
			rest[0] = "*"
		}
		out = append(out, []byte(name+" "+strings.Join(rest, " ")+"\n")...)
	}
	return out
}

// setIDBrokerLSMAttrs are the per-task LSM files of /proc/<pid>/attr that
// decide the confinement a new program gets: the current label (AppArmor
// profile, SELinux context, Smack label), the label the next exec moves to,
// and the labels the task asked for new files, keys and sockets. The helper
// runs under the tracer's, so every one must read the same for the task
// (#17286).
var setIDBrokerLSMAttrs = []string{"current", "exec", "fscreate", "keycreate", "sockcreate"}

// procAbsent reports whether err says the kernel has no such procfs entry:
// the file or link does not exist (an old kernel, no time namespace), or no
// LSM provides the attribute (EINVAL, EOPNOTSUPP, ENOSYS). A permission or
// I/O error is not absence: it says nothing about the value (#17286).
func procAbsent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS)
}

// setIDBrokerLSMRefusal compares each setIDBrokerLSMAttrs file of the task
// (who is its pid) with the tracer's ("self"). A file both sides fail to
// read with an error that says the kernel has no such attribute
// (procAbsent) is an LSM that does not have it. Any other failure, on
// either side (EACCES, EIO), is confinement nobody verified and refuses, as
// does unreadable on one side only, or different.
func setIDBrokerLSMRefusal(read func(who, name string) (string, error), who string) string {
	for _, name := range setIDBrokerLSMAttrs {
		theirs, errA := read(who, name)
		ours, errB := read("self", name)
		if errA != nil && errB != nil && procAbsent(errA) && procAbsent(errB) {
			continue
		}
		if errA != nil || errB != nil || theirs != ours {
			return "LSM attribute " + name + " differs from the tracer's"
		}
	}
	return ""
}

// setIDBrokerStatusRefusal compares the task's /proc status (theirs) with
// the tracer's (ours): pid must lead its thread group, have no_new_privs
// clear, be neither root nor capable (setIDBrokerPrivilegeRefusal), and hold
// the tracer's ids, capability sets and seccomp state. The
// helper runs with the tracer's credentials, so a task confined with less (a
// bounding set without CAP_SETUID, a seccomp filter of its own) is refused:
// a set-id exec the task made itself would have run under that confinement
// (#17286).
func setIDBrokerStatusRefusal(theirs, ours []byte, pid int) string {
	if tgid, _ := statusField(theirs, "Tgid"); tgid != strconv.Itoa(pid) {
		return "not a thread-group leader"
	}
	if nnp, _ := statusField(theirs, "NoNewPrivs"); nnp != "0" {
		// The kernel would not honour the set-id bit untraced either.
		return "NoNewPrivs is set"
	}
	if why := setIDBrokerPrivilegeRefusal(theirs); why != "" {
		return why
	}
	for _, key := range setIDBrokerSameFields {
		a, okA := statusField(theirs, key)
		b, okB := statusField(ours, key)
		if !okA && !okB && setIDBrokerKernelOptional[key] {
			continue
		}
		if !okA || !okB || a != b {
			return key + " differs from the tracer's"
		}
	}
	return ""
}

// setIDBrokerPrivilegeRefusal refuses a task that is root in any of its
// uids (real, effective, saved, filesystem) or holds any capability in its
// permitted or ambient set (#17286). Root-owned helpers in root-owned,
// closed directories are trustworthy only against a task that cannot write
// them: root (even with no capability at all, as the owner) and
// CAP_DAC_OVERRIDE, CAP_FOWNER or CAP_CHOWN can replace newuidmap, or change
// it between the broker's checks and its exec, and the broker would then run
// build code outside the trace. The broker exists for rootless builds, which
// hold no capability; a privileged task's exec stays traced, as before #17182.
func setIDBrokerPrivilegeRefusal(status []byte) string {
	uids, ok := statusField(status, "Uid")
	fields := strings.Fields(uids)
	if !ok || len(fields) != 4 {
		return "uids unreadable"
	}
	for _, u := range fields {
		if u == "0" {
			return "task is root in one of its uids"
		}
	}
	for _, key := range []string{"CapPrm", "CapEff", "CapAmb"} {
		v, ok := statusField(status, key)
		caps, err := strconv.ParseUint(v, 16, 64)
		if !ok || err != nil {
			return key + " unreadable"
		}
		if caps != 0 {
			return "task holds capabilities (" + key + " " + v + ")"
		}
	}
	return ""
}

// setIDBrokerKernelOptional are the fields an older kernel does not print
// (Seccomp_filters is 5.9 and later, the speculation lines depend on the CPU and config). Absent from both sides, the kernel has
// no such line, and Seccomp still compares the mode; absent from one side
// only refuses.
var setIDBrokerKernelOptional = map[string]bool{"Seccomp_filters": true, "Speculation_Store_Bypass": true, "SpeculationIndirectBranch": true}

// setIDBrokerSameFields are the status lines a brokered task must share
// with the tracer. A line missing from either side refuses. The capability
// sets decide what a set-id or file-capability exec gains (the new permitted
// set is bounded by CapBnd and fed by CapInh and CapAmb); Seccomp and
// Seccomp_filters tell a filter the task installed that the tracer lacks.
var setIDBrokerSameFields = []string{
	"Uid", "Gid", "Groups",
	"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb",
	"NoNewPrivs", "Seccomp", "Seccomp_filters",
	"Speculation_Store_Bypass", "SpeculationIndirectBranch",
}

// openSetIDHelper finds name in setIDHelperDirs and returns it open, with
// its fstat, once it passes setIDHelperRefusal. The lstat of the path must
// name the opened file, so the checks describe the file that runs.
func openSetIDHelper(name string) (*os.File, string, unix.Stat_t, string) {
	why := "no " + name + " in " + strings.Join(setIDHelperDirs, ", ")
	for _, dir := range setIDHelperDirs {
		path := filepath.Join(dir, name)
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err != nil {
			continue
		}
		f := os.NewFile(uintptr(fd), path) //nolint:gosec // G115: a descriptor from open(2) is non-negative
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			_ = f.Close()
			why = path + ": fstat: " + err.Error()
			continue
		}
		capSet, _ := fileCapabilityOf(f)
		facts := setIDFileFacts{uid: st.Uid, mode: st.Mode, nlink: uint64(st.Nlink), capability: capSet != nil && *capSet} //nolint:unconvert // Nlink width differs across GOARCH
		if why = setIDHelperRefusal(path, lstatT, facts); why == "" {
			if lst, err := lstatT(path); err != nil || lst.Dev != st.Dev || lst.Ino != st.Ino {
				why = path + " was replaced while it was checked"
			}
		}
		if why != "" {
			_ = f.Close()
			continue
		}
		return f, path, st, ""
	}
	return nil, "", unix.Stat_t{}, why
}

// traceeStdio returns duplicates of pid's descriptors 0, 1 and 2, taken
// with pidfd_getfd, each replaced by /dev/null when it cannot be taken.
func traceeStdio(pid int) []*os.File {
	files := make([]*os.File, 3)
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err == nil {
		defer func() { _ = unix.Close(pidfd) }()
	}
	for i := range files {
		if err == nil {
			if fd, gerr := unix.PidfdGetfd(pidfd, i, 0); gerr == nil {
				files[i] = os.NewFile(uintptr(fd), "tracee-fd-"+strconv.Itoa(i)) //nolint:gosec // G115: a descriptor is non-negative
				continue
			}
		}
		flag := os.O_WRONLY
		if i == 0 {
			flag = os.O_RDONLY
		}
		if f, oerr := os.OpenFile(os.DevNull, flag, 0); oerr == nil {
			files[i] = f
		}
	}
	return files
}

// runSetIDHelper runs the verified helper file with argv and the task's
// stdio, and returns the status the task exits with. While a fanotify group
// is open the helper's exec opens are permission events cilock's own
// handlers answer, so it starts through the guarded start.
func runSetIDHelper(helper *os.File, argv []string, pid int, fanotifyArmed bool) (status int, launched bool) {
	stdio := traceeStdio(pid)
	defer func() {
		for _, f := range stdio {
			if f != nil {
				_ = f.Close()
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), setIDHelperTimeout)
	defer cancel()
	// The verified descriptor is the child's fd 3, and the child execs it
	// through its own /proc/self/fd/3: the file checked is the file run.
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3") //nolint:gosec // G204: a verified set-id helper, validated argv
	cmd.Args = append([]string(nil), argv...)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{helper}
	if stdio[0] != nil {
		cmd.Stdin = stdio[0]
	}
	if stdio[1] != nil {
		cmd.Stdout = stdio[1]
	}
	if stdio[2] != nil {
		cmd.Stderr = stdio[2]
	}
	err := startWithoutCollector(cmd, fanotifyArmed)
	if err != nil {
		log.Warnf("cilock-trace: set-id helper %s could not be started for pid %d: %v", argv[0], pid, err)
		return setIDHelperStartFailed, false
	}
	// From here the helper ran: its status is its own.
	err = cmd.Wait()
	if err == nil {
		return 0, true
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
			if ws.Signaled() {
				return 128 + int(ws.Signal()), true
			}
			return ws.ExitStatus(), true
		}
	}
	log.Warnf("cilock-trace: set-id helper %s for pid %d ended without a wait status: %v", argv[0], pid, err)
	return setIDHelperStartFailed, true
}

// setIDBrokerPlan is a helper exec the broker has verified and will run.
type setIDBrokerPlan struct {
	helper *os.File
	path   string // the verified helper's path
	argv   []string
	digest cryptoutil.DigestSet
}

// planSetIDBroker verifies, at an execve entry stop, everything the broker
// requires before it runs anything. nil means the exec runs traced.
func (p *ptraceContext) planSetIDBroker(pid int, program string, argvAddr uintptr) *setIDBrokerPlan {
	name := filepath.Base(program)
	if why := setIDBrokerTaskRefusal(pid); why != "" {
		log.Debugf("(tracing) set-id helper exec by pid %d traced, not brokered: %s", pid, why)
		return nil
	}
	helper, helperPath, hst, why := openSetIDHelper(name)
	if why != "" {
		log.Debugf("(tracing) set-id helper exec by pid %d traced, not brokered: %s", pid, why)
		return nil
	}
	plan := &setIDBrokerPlan{helper: helper, path: helperPath}
	if why := p.fillSetIDBrokerPlan(plan, pid, program, argvAddr, hst); why != "" {
		_ = helper.Close()
		log.Debugf("(tracing) %s exec by pid %d traced, not brokered: %s", program, pid, why)
		return nil
	}
	return plan
}

// fillSetIDBrokerPlan binds the task's exec to the verified helper and
// takes its argv and digest, or says why it cannot.
func (p *ptraceContext) fillSetIDBrokerPlan(plan *setIDBrokerPlan, pid int, program string, argvAddr uintptr, hst unix.Stat_t) string {
	// The task's path only selects the helper. It must reach the verified
	// file; a rewrite after this read only loses the task its exec, since
	// that exec never runs. The path is walked as the tracee's, with every
	// mount on it decided before it is landed on (programServed, #24814).
	pin, served := programServed(pid, program)
	if served {
		return "exec name not walked to a kernel-served file (missing, unplaceable, or on a userspace-served mount)"
	}
	var tst unix.Stat_t
	err := unix.Fstat(pin, &tst)
	_ = unix.Close(pin)
	if err != nil || tst.Dev != hst.Dev || tst.Ino != hst.Ino {
		return "not " + plan.path
	}
	argv, ok := readExecArgv(pid, argvAddr)
	if !ok {
		return "argv unreadable or over the bound"
	}
	if why := setIDHelperArgvRefusal(filepath.Base(plan.path), argv); why != "" {
		return why
	}
	digest, _, _, err := p.digestFileWithIdentity(plan.helper)
	if err != nil {
		return "helper digest: " + err.Error()
	}
	plan.argv, plan.digest = argv, digest
	return ""
}

// kernelNativeExecveEntry asks the kernel, not the registers, whether pid is
// stopped at the entry of a native execve. The registers cannot say: a 64-bit
// x86 task can enter the ia32 table with int $0x80 while its CS still reads
// 0x33, and its RDI and RSI can hold a helper's path and argv, so a register
// check takes compat syscall 59 for execve; the exit_group rewrite then lands
// in the ia32 table and the task runs on past a record naming the helper.
// Every other answer refuses the broker and leaves the exec traced: a compat
// entry, an exit or a non-execve stop, a short record, and a kernel without
// PTRACE_GET_SYSCALL_INFO (before 5.3, RHEL and Rocky Linux 8's 4.18
// included), which has no way to tell the two ABIs apart that a sibling
// thread cannot forge.
func (p *ptraceContext) kernelNativeExecveEntry(pid int) bool {
	read := p.syscallInfo
	if read == nil {
		read = ptraceSyscallInfo
	}
	info, err := read(pid)
	if err != nil {
		log.Debugf("(tracing) pid %d: PTRACE_GET_SYSCALL_INFO: %v; the syscall ABI is unknown, so the exec is traced, not brokered", pid, err)
		return false
	}
	return nativeAuditArch != 0 && info.op == unix.PTRACE_SYSCALL_INFO_ENTRY && info.arch == nativeAuditArch && info.nr == unix.SYS_EXECVE
}

// brokerSetIDHelper is called at an execve entry stop. When the exec is the
// distribution's uid/gid map helper and the kernel would not honour its
// set-id bit under this trace, it runs the helper on the task's behalf and
// turns the task's execve into exit_group(status). It reports whether it
// did; when it did not, the exec runs traced as any other.
func (p *ptraceContext) brokerSetIDHelper(pid int, regs unix.PtraceRegs, program string, argvAddr uintptr) bool {
	if program == "" || !setIDHelperNames[filepath.Base(program)] || !nativeSyscallABI(regs) || !p.kernelNativeExecveEntry(pid) || tracerHoldsSysPtrace() {
		return false
	}
	plan := p.planSetIDBroker(pid, program, argvAddr)
	if plan == nil {
		return false
	}
	defer func() { _ = plan.helper.Close() }()
	// The task's call becomes exit_group BEFORE the helper runs: from here
	// no outcome resumes the task into its own exec. A rewrite that fails
	// leaves the exec to run traced, and nothing has run yet.
	if err := setSyscallExitGroup(pid, regs, setIDHelperStartFailed); err != nil {
		log.Debugf("(tracing) %s exec by pid %d: syscall rewrite failed (%v); traced, not brokered", program, pid, err)
		return false
	}
	if p.brokeredExit == nil {
		p.brokeredExit = make(map[int]bool)
	}
	p.brokeredExit[pid] = true
	status, launched := runSetIDHelper(plan.helper, plan.argv, pid, p.fanotifyArmed)
	if err := setSyscallExitGroup(pid, regs, status); err != nil {
		log.Warnf("cilock-trace: pid %d exits %d, not the set-id helper's status %d: %v", pid, setIDHelperStartFailed, status, err)
	}
	p.recordBrokeredExec(pid, plan, status, launched)
	return true
}

// killContinuedBrokered ends a task that stopped at a syscall after its execve
// was turned into exit_group for a brokered helper. exit_group does not return,
// so a task that got here ran on because a filter it inherited refused the
// rewritten call; its program was recorded as the helper, so it must not run.
func (p *ptraceContext) killContinuedBrokered(pid int) {
	delete(p.brokeredExit, pid)
	log.Warnf("cilock-trace: pid %d survived the exit_group that replaced its brokered set-id helper exec; killing it", pid)
	_ = unix.Kill(pid, unix.SIGKILL)
	p.setIDBrokerContinued++
}

// recordBrokeredExec files the brokered helper as the task's exec.
func (p *ptraceContext) recordBrokeredExec(pid int, plan *setIDBrokerPlan, status int, launched bool) {
	rec := p.recordForExec(pid)
	if b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status"); err == nil { //nolint:gosec // G304: a tracee's procfs status
		if ppid, err := getPPIDFromStatus(b); err == nil {
			rec.ParentPID = ppid
		}
	}
	if !launched {
		// The helper never ran: no program, digest or argv of it is evidence
		// of anything the task did. Say so, and file nothing as run.
		rec.SyscallEvents = append(rec.SyscallEvents, SyscallEvent{
			Syscall: "execve",
			Path:    plan.path,
			Detail: setIDHelperLaunchFailed + ": the tracer could not start the verified helper, which did not run; " +
				"the task exited " + strconv.Itoa(status) + " without its exec having run",
		})
		delete(p.pendingExec, pid)
		return
	}
	rec.setProgram(plan.path, plan.digest)
	rec.setExeDigest(nil, "", "", execImage{})
	rec.Comm = filepath.Base(plan.path)
	rec.Cmdline = procCmdline(strings.Join(plan.argv, "\x00"))
	rec.SyscallEvents = append(rec.SyscallEvents, SyscallEvent{
		Syscall: "execve",
		Path:    plan.path,
		Detail: setIDHelperBrokered + ": the kernel ignores a set-id bit under an unprivileged tracer, so the tracer ran " +
			"the verified helper itself with this argv and the task exited with its status (" + strconv.Itoa(status) +
			"); the program digest is of the file run; what the helper did itself is not recorded",
	})
	p.setIDBrokered++
	delete(p.pendingExec, pid)
}
