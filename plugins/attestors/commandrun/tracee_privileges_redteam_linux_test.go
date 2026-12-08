// jade:ring local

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
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"golang.org/x/sys/unix"
)

// TestTracedBuildCannotTurnOnTheTracer is the attacker's view of the tracee
// privilege drop: cilock runs as root with no SUDO_UID, as in every container
// (docker --privileged, --cap-add, a Kubernetes pod), and the traced build
// tries to reach the tracer, which is this test process. Each attack is the
// build using a privilege the tracer holds: load a kprobe program or a
// CAP_BPF map, enumerate the tracer's programs to detach them, the same from
// a fresh user namespace, seize the tracer with ptrace, open its memory, take
// its descriptors with pidfd_getfd, mount, and regain capabilities through a
// setuid-root, a setuid-other and a file-capability copy of itself.
//
// The "inherit" case is the control: the build keeps cilock's privileges, as
// every traced build in a container did before the drop, and the same attacks
// must succeed there. That proves each attack is real, so its failure in the
// dropping cases is the drop and not a malformed syscall.
func TestTracedBuildCannotTurnOnTheTracer(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs a root tracer; the matrix runs it as root")
	}
	src, err := os.ReadFile("testdata/tracee_attack.c")
	if err != nil {
		t.Fatal(err)
	}
	dir := traversableTempDir(t)
	bin := compileC(t, dir, "tracee_attack", string(src))
	probes := makeRegainProbes(t, dir, bin)
	mnt := filepath.Join(dir, "mnt")
	if err := os.Mkdir(mnt, 0o777); err != nil { //nolint:gosec // the tracee may run as 65534
		t.Fatal(err)
	}
	_ = os.Chmod(mnt, 0o777) //nolint:gosec // the tracee may run as 65534

	type tcase struct {
		name, backend, user string
		sudo                bool
		wantUID             uint32
		wantDrop            string
	}
	cases := []tcase{
		{name: "inherit control", backend: "ebpf", user: traceeUserInherit, wantDrop: TraceeDropInherited},
		{name: "root-capless", backend: "ebpf", wantDrop: TraceeDropRootCapless},
		{name: "root-capless", backend: "ptrace", wantDrop: TraceeDropRootCapless},
		{name: "override user", backend: "ebpf", user: "65534:65534", wantUID: 65534, wantDrop: TraceeDropUser},
		{name: "override user", backend: "ptrace", user: "65534:65534", wantUID: 65534, wantDrop: TraceeDropUser},
		{name: "override root", backend: "ebpf", user: "0:0", wantDrop: TraceeDropUser},
		{name: "sudo unchanged", backend: "ebpf", sudo: true, wantUID: 65534, wantDrop: TraceeDropSudo},
	}
	for _, tc := range cases {
		t.Run(tc.name+"/"+tc.backend, func(t *testing.T) {
			t.Setenv(EnvVarTraceMode, tc.backend)
			if tc.backend == "ebpf" {
				skipIfNoEBPFCaps(t)
			}
			t.Setenv(traceeUserEnv, tc.user)
			t.Setenv("HOME", "/root") // root's, as sudo leaves it
			t.Setenv("SUDO_UID", "")
			t.Setenv("SUDO_GID", "")
			if tc.sudo {
				t.Setenv("SUDO_UID", "65534")
				t.Setenv("SUDO_GID", "65534")
			}
			argv := append([]string{bin, strconv.Itoa(os.Getpid()), mnt}, probes...)
			rc := runTracedAttack(t, argv)
			got, regained := parseAttackOutput(t, rc.Stdout)

			if rc.host == nil || rc.host.Tracee == nil {
				t.Fatalf("no _meta.host.tracee recorded")
			}
			rec := rc.host.Tracee
			if rec.Drop != tc.wantDrop || rec.UID == nil || *rec.UID != tc.wantUID {
				t.Errorf("_meta.host.tracee = %+v, want drop %q uid %d", rec, tc.wantDrop, tc.wantUID)
			}
			if !strings.Contains(rc.Stdout, fmt.Sprintf("self uid=%d\n", tc.wantUID)) {
				t.Errorf("tracee did not run as uid %d:\n%s", tc.wantUID, rc.Stdout)
			}
			// A build dropped to another user must not be handed root's HOME.
			if tc.wantUID != 0 && strings.Contains(rc.Stdout, "self home="+os.Getenv("HOME")+"\n") {
				t.Errorf("tracee running as uid %d kept root's HOME %q", tc.wantUID, os.Getenv("HOME"))
			}

			if tc.wantDrop == TraceeDropInherited {
				// The control: before the drop, a build reached the tracer.
				for _, a := range []string{"bpf_map_queue", "bpf_prog_kprobe", "ptrace_seize", "proc_mem_rw", "mount"} {
					if got[a] != "ok" {
						t.Errorf("control: %s = %s; the attack itself is broken, so its failure elsewhere proves nothing", a, got[a])
					}
				}
				if r := regained["filecap"]; r.capeff == 0 {
					t.Errorf("control: the file-capability probe had no capabilities (%+v); the regain probe proves nothing", r)
				}
				// The seize must be undone before the attack goes on. Held, it
				// parks this process's main thread at its next signal (Go's
				// preemption SIGURG) with only the attack able to resume it,
				// while the attack execs its probes through FAN_OPEN_PERM,
				// which only this process answers: both wait for good (#24627).
				if !strings.Contains(rc.Stdout, "tracer tracerpid 0\n") {
					t.Errorf("control: the seized tracer was not released before the next attack:\n%s", rc.Stdout)
				}
				return
			}

			for a, want := range map[string]unix.Errno{
				"bpf_map_queue": unix.EPERM, "bpf_prog_kprobe": unix.EPERM, "bpf_prog_get_next_id": unix.EPERM,
				"ptrace_seize": unix.EPERM, "proc_mem_rw": unix.EACCES, "mount": unix.EPERM,
			} {
				if got[a] != want.Error() {
					t.Errorf("%s = %s, want %s: the build used a privilege the tracer holds", a, got[a], want.Error())
				}
			}
			if v := got["pidfd_getfd"]; v != unix.EPERM.Error() && v != unix.ENOSYS.Error() {
				t.Errorf("pidfd_getfd = %s, want %s: the build took one of the tracer's descriptors", v, unix.EPERM.Error())
			}
			// A user namespace grants every capability inside it, none over
			// the tracer's namespace: refused to create, or created and still
			// no bpf.
			if v := got["userns_bpf"]; v == "ok" {
				t.Errorf("userns_bpf = ok: a new user namespace gave the build CAP_BPF")
			}
			// Same-uid signalling is the residual a root build keeps: it can
			// stop or kill the tracer (the trace is then lost, never forged).
			// Another uid cannot.
			if tc.wantUID != 0 && got["kill0"] != unix.EPERM.Error() {
				t.Errorf("kill0 = %s, want %s for a build running as uid %d", got["kill0"], unix.EPERM.Error(), tc.wantUID)
			}
			for name, r := range regained {
				// The kernel refuses to exec a capability-dumb file whose
				// file capabilities the bounding set cannot grant: that is
				// the regain refused, not a probe that failed to start.
				if !r.ran && r.execErrno == int(unix.EPERM) && name == "filecap" {
					continue
				}
				if !r.ran {
					t.Errorf("probe %s did not run (exec errno %d)", name, r.execErrno)
					continue
				}
				if r.capeff != 0 {
					t.Errorf("probe %s regained capabilities %#x through exec", name, r.capeff)
				}
				if r.euid != tc.wantUID {
					t.Errorf("probe %s ran with euid %d, want %d: a set-id bit took effect", name, r.euid, tc.wantUID)
				}
				if tc.wantDrop != TraceeDropSudo || setprivOnPath() {
					if !r.nnp {
						t.Errorf("probe %s ran without no_new_privs", name)
					}
				}
			}
			if tc.wantDrop == TraceeDropRootCapless {
				if rec.CapBounding == nil || len(*rec.CapBounding) != 0 || rec.NoNewPrivs == nil || !*rec.NoNewPrivs {
					t.Errorf("root-capless read-back %+v, want an empty bounding set and no_new_privs", rec)
				}
				// No wrapper: the program record still describes what ran.
				if rc.Program != nil && rc.Program.BindingReason == programReasonExecTargetChanged {
					t.Errorf("the drop rewrote the exec target: %+v", rc.Program)
				}
			}
		})
	}
}

func setprivOnPath() bool {
	_, err := exec.LookPath("setpriv")
	return err == nil
}

type regain struct {
	ran       bool
	execErrno int
	euid      uint32
	capeff    uint64
	nnp       bool
}

// traversableTempDir is a t.TempDir another uid can reach: t.TempDir makes
// two 0700 levels, and the override and sudo cases start the build as 65534.
func traversableTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{filepath.Dir(dir), dir} {
		if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // the tracee may run as 65534
			t.Fatal(err)
		}
	}
	return dir
}

// parseAttackOutput reads tracee_attack's lines: each attack's outcome as
// "ok" or the errno's text, and each probe's identity.
func parseAttackOutput(t *testing.T, out string) (map[string]string, map[string]regain) {
	t.Helper()
	got := map[string]string{}
	regained := map[string]regain{}
	current := ""
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) == 3 && f[0] == "attack" && f[2] == "ok":
			got[f[1]] = "ok"
		case len(f) == 4 && f[0] == "attack" && f[2] == "errno":
			n, err := strconv.Atoi(f[3])
			if err != nil {
				t.Fatalf("bad line %q", line)
			}
			got[f[1]] = unix.Errno(n).Error() //nolint:gosec // G115: an errno
		case len(f) == 2 && f[0] == "probe-of":
			current = strings.TrimPrefix(filepath.Base(f[1]), "tracee_attack-")
			regained[current] = regain{}
		case len(f) == 5 && f[0] == "probe" && current != "":
			r := regain{ran: true}
			for _, kv := range f[1:] {
				k, v, _ := strings.Cut(kv, "=")
				switch k {
				case "euid":
					n, _ := strconv.ParseUint(v, 10, 32)
					r.euid = uint32(n)
				case "capeff":
					r.capeff, _ = strconv.ParseUint(v, 16, 64)
				case "nnp":
					r.nnp = v == "1"
				}
			}
			regained[current] = r
		case len(f) == 3 && f[0] == "probe" && f[1] == "exec-failed" && current != "":
			n, err := strconv.Atoi(strings.TrimPrefix(f[2], "errno="))
			if err != nil {
				t.Fatalf("bad line %q", line)
			}
			regained[current] = regain{execErrno: n}
		}
	}
	for _, a := range []string{"bpf_map_queue", "bpf_prog_kprobe", "bpf_prog_get_next_id", "userns_bpf",
		"ptrace_seize", "proc_mem_rw", "pidfd_getfd", "mount", "kill0"} {
		if _, ok := got[a]; !ok {
			t.Fatalf("attack %s reported nothing; tracee output:\n%s", a, out)
		}
	}
	t.Logf("attacks: %v", got)
	t.Logf("probes: %+v", regained)
	return got, regained
}

// makeRegainProbes copies the attack program three ways: setuid root,
// setuid and setgid to another user, and with a security.capability xattr
// granting CAP_SYS_ADMIN and CAP_BPF. Each prints the identity it ran with.
func makeRegainProbes(t *testing.T, dir, bin string) []string {
	t.Helper()
	copyTo := func(name string) string {
		p := filepath.Join(dir, "tracee_attack-"+name)
		in, err := os.Open(bin) //nolint:gosec // the test's own build output
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = in.Close() }()
		out, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755) //nolint:gosec // a probe the tracee executes
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(out, in); err != nil {
			t.Fatal(err)
		}
		if err := out.Close(); err != nil {
			t.Fatal(err)
		}
		return p
	}
	suidRoot := copyTo("suidroot")
	if err := os.Chown(suidRoot, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(suidRoot, 0o755|os.ModeSetuid); err != nil { //nolint:gosec // the probe under test
		t.Fatal(err)
	}
	suidOther := copyTo("suidother")
	if err := os.Chown(suidOther, 1234, 1234); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(suidOther, 0o755|os.ModeSetuid|os.ModeSetgid); err != nil { //nolint:gosec // the probe under test
		t.Fatal(err)
	}
	fileCap := copyTo("filecap")
	// vfs_cap_data revision 2, effective flag set; permitted CAP_SYS_ADMIN (21)
	// in the low word and CAP_BPF (39) in the high word.
	xattr := make([]byte, 20)
	binary.LittleEndian.PutUint32(xattr[0:], 0x02000000|0x1)
	binary.LittleEndian.PutUint32(xattr[4:], 1<<21)
	binary.LittleEndian.PutUint32(xattr[12:], 1<<(39-32))
	if err := unix.Setxattr(fileCap, "security.capability", xattr, 0); err != nil {
		t.Fatalf("set the file capability on %s: %v", fileCap, err)
	}
	if st, err := os.Stat(suidRoot); err != nil || st.Mode()&os.ModeSetuid == 0 {
		t.Fatalf("setuid bit did not stick on %s: %v %v", suidRoot, st, err)
	}
	var sfs unix.Statfs_t
	if err := unix.Statfs(dir, &sfs); err == nil && sfs.Flags&unix.ST_NOSUID != 0 {
		t.Fatalf("%s is mounted nosuid: the regain probes would prove nothing", dir)
	}
	return []string{suidRoot, suidOther, fileCap}
}

// runTracedAttack runs argv under the tracing attestor in the backend the
// environment selects, and returns the attestor.
func runTracedAttack(t *testing.T, argv []string) *CommandRun {
	t.Helper()
	rc, err := attestTraced(t, argv)
	if err != nil {
		t.Fatalf("attest: %v\nstdout:\n%s\nstderr:\n%s", err, rc.Stdout, rc.Stderr)
	}
	if rc.ExitCode != 0 {
		t.Fatalf("tracee_attack exited %d\nstdout:\n%s\nstderr:\n%s", rc.ExitCode, rc.Stdout, rc.Stderr)
	}
	return rc
}

// attestTraced runs argv under the tracing attestor and returns the
// attestor with Attest's error.
func attestTraced(t *testing.T, argv []string) (*CommandRun, error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	actx, err := attestation.NewContext("tracee-attack", []attestation.Attestor{},
		attestation.WithContext(ctx),
		attestation.WithWorkingDir(traversableTempDir(t)),
		attestation.WithHashes(defaultHashes()),
		attestation.WithCachePatternOptions(attestation.CachePatternOptions{DisableDefaults: true, DisableSystemQuery: true}),
	)
	if err != nil {
		t.Fatal(err)
	}
	rc := New(WithCommand(argv), WithTracing(true), WithSilent(true))
	// Attest runs on this goroutine, whose thread the drop locks and hardens
	// for good; t.Run's goroutine ends with the subtest, and the thread with it.
	return rc, rc.Attest(actx)
}

// TestTracedFileCapCommandKeepsNothingWithoutSetuidFixup is the container
// Codex described on #17639: SECBIT_NO_SETUID_FIXUP inherited and no
// CAP_SETPCAP. The bounding set cannot be emptied, the setuid to the build
// user keeps the permitted set, and no_new_privs only intersects an exec's
// gain with that kept set, so a file-capability program run as the initial
// command would keep CAP_SYS_ADMIN and CAP_BPF under drop "user". The drop
// must refuse before the program starts.
func TestTracedFileCapCommandKeepsNothingWithoutSetuidFixup(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs a root tracer; the matrix runs it as root")
	}
	src, err := os.ReadFile("testdata/tracee_attack.c")
	if err != nil {
		t.Fatal(err)
	}
	dir := traversableTempDir(t)
	bin := compileC(t, dir, "tracee_attack", string(src))
	fileCap := makeRegainProbes(t, dir, bin)[2]
	for _, tc := range []struct{ name, user string }{{"override user", "65534:65534"}, {"sudo", ""}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvVarTraceMode, "ptrace")
			t.Setenv(traceeUserEnv, tc.user)
			t.Setenv("SUDO_UID", "")
			t.Setenv("SUDO_GID", "")
			if tc.user == "" {
				t.Setenv("SUDO_UID", "65534")
				t.Setenv("SUDO_GID", "65534")
			}
			// Never unlocked: this thread's securebits and capabilities change
			// for good, and it ends with the subtest's goroutine. Attest forks
			// the build from this same goroutine.
			runtime.LockOSThread()
			const secbitNoSetuidFixup = 1 << 2
			if err := unix.Prctl(unix.PR_SET_SECUREBITS, secbitNoSetuidFixup, 0, 0, 0); err != nil {
				t.Fatalf("set SECBIT_NO_SETUID_FIXUP: %v", err)
			}
			hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
			var data [2]unix.CapUserData
			if err := unix.Capget(&hdr, &data[0]); err != nil {
				t.Fatal(err)
			}
			data[0].Effective &^= 1 << unix.CAP_SETPCAP
			data[0].Permitted &^= 1 << unix.CAP_SETPCAP
			if err := unix.Capset(&hdr, &data[0]); err != nil {
				t.Fatalf("drop CAP_SETPCAP: %v", err)
			}
			rc, err := attestTraced(t, []string{fileCap, "probe"})
			if strings.Contains(rc.Stdout, "probe uid=") {
				t.Fatalf("the file-capability command ran (%q), attest err %v", strings.TrimSpace(rc.Stdout), err)
			}
			if err == nil || !strings.Contains(err.Error(), "bounding set") {
				t.Fatalf("attest err = %v, want the drop refused over the bounding set", err)
			}
		})
	}
}
