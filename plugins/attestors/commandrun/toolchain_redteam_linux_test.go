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

// Holes the toolchain red-team matrix (scripts/tracer-redteam) found: each test is the
// smallest build shape that loses a dependency's bytes from the materials, under the tracer
// modes a CI step really runs (ptrace, eBPF, eBPF beside fanotify).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/fanotify"
	"golang.org/x/sys/unix"
)

// redteamPins maps a leaf to the issue tracking its known loss. A pinned leaf that still loses
// skips with the issue number (CILOCK_KNOWN_FAILING=1 makes it fail, to demonstrate the hole);
// one that captures passes, so the fix shows up as a pass. An unpinned leaf always fails.
var redteamPins = map[string]int{
	"TestReadByAPrestartedBuildServerIsNotSilent/ptrace":            15931,
	"TestReadByAPrestartedBuildServerIsNotSilent/ebpf":              15931,
	"TestReadByAPrestartedBuildServerIsNotSilent/ebpf+fanotify":     15931,
	"TestReadInsideAChrootIsNotBoundToTheOutsideFile/ebpf":          15947,
	"TestReadInsideAChrootIsNotBoundToTheOutsideFile/ebpf+fanotify": 15947,
}

func redteamLoss(t *testing.T, format string, args ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, args...)
	// runOffLeader may run the body as an off-leader subtest: the pin is the leaf's.
	if n, ok := redteamPins[strings.TrimSuffix(t.Name(), "/off-leader")]; ok && os.Getenv("CILOCK_KNOWN_FAILING") != "1" {
		t.Skipf("known loss #%d (CILOCK_KNOWN_FAILING=1 fails it): %s", n, msg)
	}
	t.Error(msg)
}

// redteamReadEnv makes this test binary, as a child, trace `cat <file>` from wherever it was
// started (inside a chroot, for TestMaterialsWhenCilockRunsInAChroot) and print one JSON line:
// the material digest it recorded for the file, and the fanotify-only digests it kept instead.
const redteamReadEnv = "COMMANDRUN_TEST_REDTEAM_READ"

type redteamReadResult struct {
	Err          string            `json:"err,omitempty"`
	Digest       string            `json:"digest,omitempty"`
	Unhashed     string            `json:"unhashed,omitempty"` // the reason, when the read is an unhashed open
	FanotifyOnly map[string]string `json:"fanotifyOnly,omitempty"`
}

func init() {
	file := os.Getenv(redteamReadEnv)
	if file == "" {
		return
	}
	var res redteamReadResult
	defer func() {
		b, _ := json.Marshal(res)
		fmt.Println("REDTEAM " + string(b))
		os.Exit(0)
	}()
	ws := filepath.Join(filepath.Dir(file), "ws")
	actx, err := attestation.NewContext("redteam-read", []attestation.Attestor{},
		attestation.WithContext(context.Background()), attestation.WithWorkingDir(ws),
		attestation.WithHashes(defaultHashes()),
		attestation.WithCachePatternOptions(attestation.CachePatternOptions{DisableSystemQuery: true}))
	if err != nil {
		res.Err = err.Error()
		return
	}
	rc := New(WithCommand([]string{"/bin/sh", "-c", "cat '" + file + "' >/dev/null"}), WithTracing(true), WithSilent(true))
	if err := rc.Attest(actx); err != nil {
		res.Err = "attest: " + err.Error()
		return
	}
	if in, ok := rc.TraceInputs()[file]; ok {
		res.Digest = in.Digest["sha256"]
	}
	for _, p := range rc.Processes {
		for _, u := range p.UnhashedOpens {
			if u.Path == file {
				res.Unhashed = u.Reason
			}
		}
	}
	if rc.Summary != nil {
		res.FanotifyOnly = rc.Summary.FanotifyOnlyDigests
	}
}

// A build that runs cilock inside a chroot (mock, pbuilder, sbuild, debootstrap-based
// builders) loses every material on eBPF beside fanotify: fanotify names each file by its
// path outside the chroot (/<chroot>/dep/x) while eBPF records /dep/x, so no open is joined
// to its digest. The digest lands in fanotifyOnlyDigests under the outside name and the
// material is gone, behind an opens-unhashed gap (#13480). Measured by the matrix on 6.8
// (cell ps-cilock-in-chroot, a copied root): ptrace 1/1, ebpf 1/1, ebpf+fanotify 0/1. In this
// test's jail (the host root bind-mounted, #13480's shape) eBPF with fanotify off loses it too.
//
// eBPF beside fanotify lost it again in 4 runs of 5 (#17174, kernel-matrix run 42255906862: 24/30
// on 6.8 and 7.0, 23/30 on 5.15). The build runs in a mount namespace of its own, so fanotify's
// readlink, made from cilock's root in the other namespace, named every file from the
// namespace's root, the jail's host path in front; eBPF names it from the build's root. With
// fanotify on the eBPF hasher leaves a read it could not pin by descriptor to fanotify, so a
// read whose descriptor was gone before the capture pool reached it was joined to nothing. The
// no-fd-capture case makes every capture miss (CILOCK_DEV_EBPF_NO_FD_CAPTURE), the ordering that
// lost, so it fails on every run without the fix.
func TestMaterialsWhenCilockRunsInAChroot(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Geteuid() != 0 {
		t.Skip("chroot and tracing need root")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, mode, fanotify string
		noFdCapture          bool
	}{
		{"ptrace", traceModeNamePtrace, "off", false},
		// ptrace with fanotify named files from cilock's root under a chroot
		// too, the mismatch #17174's fix (fdPath) also covers.
		{"ptrace+fanotify", traceModeNamePtrace, "1", false},
		{"ebpf", "ebpf", "off", false},
		{"ebpf+fanotify", "ebpf", "1", false},
		{"ebpf+fanotify-no-fd-capture", "ebpf", "1", true},
	} {
		t.Run(tc.name, runOffLeader(func(t *testing.T) {
			useTraceMode(t, tc.mode)
			// The chroot is the whole host tree bind-mounted under a temp dir, so every path
			// (this binary, /bin/sh, the dependency) is the same inside as out; only the root moved.
			// NOT t.TempDir: its cleanup removes recursively, and through a mount it
			// left behind that would be the host's root. Only rmdir after the unmount.
			// The bind lives in a private mount namespace of this subtest's own
			// thread: on a host whose / is shared, a bind and its MNT_DETACH in the
			// host namespace propagate, and the detach once unmounted a kernel-matrix
			// guest's own filesystems (rocky8, #15976). The thread is never
			// unlocked, so it and its namespace end with the subtest; exec forks
			// from this thread, so the chrooted child sees the bind.
			//
			// Never on the thread-group leader: Go does not end it, so it would stay
			// in this private namespace for the rest of the binary, and every later
			// test that reads a mount through /proc/<pid> would see this
			// namespace's copies, not its own (TestParkTestsHoldWhenTheLeaderIsInAnotherMountNS).
			runtime.LockOSThread()
			if unix.Gettid() == unix.Getpid() {
				t.Fatal("the subtest is on the thread-group leader; runOffLeader should have moved it")
			}
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				t.Skipf("a private mount namespace for the chroot: %v", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
				t.Fatalf("make the subtest's mounts private: %v", err)
			}
			jail, err := os.MkdirTemp("", "redteam-chroot")
			if err != nil {
				t.Fatal(err)
			}
			if err := unix.Mount("/", jail, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
				_ = os.Remove(jail)
				t.Skipf("bind-mount / for the chroot: %v", err)
			}
			t.Cleanup(func() {
				if unix.Unmount(jail, unix.MNT_DETACH) == nil {
					_ = os.Remove(jail)
				}
			})
			base := t.TempDir()
			// Root is not enough: a container runner can be uid 0 without
			// CAP_SYS_ADMIN, where fanotify_init is refused.
			if tc.fanotify == "1" {
				if err := fanotify.Probe(base); err != nil {
					t.Skipf("fanotify unavailable: %v", err)
				}
			}
			if err := os.MkdirAll(filepath.Join(base, "ws"), 0o755); err != nil {
				t.Fatal(err)
			}
			dep := filepath.Join(base, "dep.whl")
			body := []byte("a dependency archive read by a chrooted build\n")
			if err := os.WriteFile(dep, body, 0o444); err != nil { //nolint:gosec // read-only, as a cache is
				t.Fatal(err)
			}
			sum := sha256.Sum256(body)
			want := hex.EncodeToString(sum[:])

			cmd := exec.Command(self, "-test.run=^$") //nolint:gosec // this test binary
			cmd.Env = append(os.Environ(), redteamReadEnv+"="+dep, EnvVarFanotify+"="+tc.fanotify)
			if tc.noFdCapture {
				cmd.Env = append(cmd.Env, "CILOCK_DEV_EBPF_NO_FD_CAPTURE=1")
			}
			cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: jail}
			cmd.Dir = "/"
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("chrooted child: %v\n%s", err, out)
			}
			var res redteamReadResult
			var answered bool
			for _, l := range strings.Split(string(out), "\n") {
				if s, ok := strings.CutPrefix(l, "REDTEAM "); ok {
					if err := json.Unmarshal([]byte(s), &res); err != nil {
						t.Fatalf("chrooted child's answer %q: %v", s, err)
					}
					answered = true
				}
			}
			// Only a child that ran and answered can show a loss; anything else is the
			// harness failing, never an admitted known loss.
			if !answered {
				t.Fatalf("chrooted child gave no REDTEAM answer:\n%s", out)
			}
			switch {
			case res.Err != "":
				t.Fatalf("child: %s\n%s", res.Err, out)
			case res.Digest == "" && res.Unhashed == "":
				// Not even a gap: the read vanished from the attestation.
				t.Errorf("%s read inside the chroot is no material and no unhashed open (fanotify-only digests: %v)", dep, res.FanotifyOnly)
			case res.Digest == "":
				redteamLoss(t, "%s read inside the chroot is no material, an unhashed open (%s; fanotify-only digests: %v)", dep, res.Unhashed, res.FanotifyOnly)
			case res.Digest != want:
				t.Errorf("%s material sha256 %s, want %s", dep, res.Digest, want)
			}
		}))
	}
}

// runOffLeader runs body as a test that never lands on the thread-group
// leader. It locks the test goroutine to its thread for all of body. On a
// thread that is not the leader, body runs there; on the leader, the lock
// keeps the leader held while body runs as a subtest of its own, whose
// goroutine then cannot be put there. body's own LockOSThread nests inside,
// so its thread still ends with its goroutine.
func runOffLeader(body func(t *testing.T)) func(t *testing.T) {
	return func(t *testing.T) {
		runtime.LockOSThread()
		// Held through body either way: unlocked, the goroutine could move
		// onto the leader before body locks its own thread (Codex on #16452).
		defer runtime.UnlockOSThread()
		if unix.Gettid() != unix.Getpid() {
			body(t)
			return
		}
		t.Run("off-leader", body)
	}
}

// redteamServerEnv / redteamClientEnv make this test binary a tiny file server (listening on the
// named unix socket, reading whatever path a client sends) or its client. They stand in for a
// build server the step talks to: a Gradle or Kotlin daemon, sccache, a Bazel server, tsc
// --watch, a language server.
const (
	redteamServerEnv = "COMMANDRUN_TEST_REDTEAM_SERVER"
	redteamClientEnv = "COMMANDRUN_TEST_REDTEAM_CLIENT"
)

func init() {
	if sock := os.Getenv(redteamServerEnv); sock != "" {
		l, err := net.Listen("unix", sock)
		if err != nil {
			os.Exit(2)
		}
		for {
			c, err := l.Accept()
			if err != nil {
				os.Exit(0)
			}
			buf := make([]byte, 4096)
			n, _ := c.Read(buf)
			b, err := os.ReadFile(string(buf[:n]))
			fmt.Fprintf(c, "%d %v", len(b), err)
			_ = c.Close()
		}
	}
	if req := os.Getenv(redteamClientEnv); req != "" {
		sock, path, _ := strings.Cut(req, "|")
		c, err := net.Dial("unix", sock)
		if err != nil {
			fmt.Println("dial:", err)
			os.Exit(1)
		}
		_, _ = c.Write([]byte(path))
		b, _ := io.ReadAll(c)
		fmt.Println(string(b))
		os.Exit(0)
	}
}

// A build server started before the step (a Gradle daemon an earlier step started, sccache, a
// Bazel server) reads the dependency on the step's behalf: the step only talks to it over a
// unix socket. Every mode loses the read, and the trace names no gap for it, so the attestation
// claims a build that read nothing of the dependency. Measured by the matrix on 6.8: cell
// gradle-daemon-prestarted (commons-text 1.9, CVE-2022-42889) 0/1 in ptrace, ebpf and
// ebpf+fanotify, on main and on the cache-read fix; so are ct-docker-run and
// ct-buildkit-cache-mount (dockerd and BuildKit read for the step), and ps-prestarted-server
// reproduces it with a 10-line server. The trace does record the client's connect to the
// server's socket. Fix bar (#15931): either the bytes become evidence, or the coverage carries
// a gap naming the hand-off to a process outside the traced tree (proposed kind
// "untraced-peer-process"), so a verifier cannot read the trace as complete.
func TestReadByAPrestartedBuildServerIsNotSilent(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Geteuid() != 0 {
		t.Skip("tracing needs root")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, mode, fanotify string }{
		{"ptrace", traceModeNamePtrace, "off"},
		{"ebpf", "ebpf", "off"},
		{"ebpf+fanotify", "ebpf", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useTraceMode(t, tc.mode)
			t.Setenv(EnvVarFanotify, tc.fanotify)
			base := t.TempDir()
			if err := os.Chmod(base, 0o755); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
				t.Fatal(err)
			}
			ws := filepath.Join(base, "ws")
			if err := os.MkdirAll(ws, 0o777); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
				t.Fatal(err)
			}
			dep := filepath.Join(base, "commons-text-1.9.jar")
			body := []byte("the dependency a build server reads for the step\n")
			if err := os.WriteFile(dep, body, 0o444); err != nil { //nolint:gosec // read-only, as a cache is
				t.Fatal(err)
			}
			sock := filepath.Join(base, "server.sock")
			srv := exec.Command(self, "-test.run=^$") //nolint:gosec // this test binary
			srv.Env = append(os.Environ(), redteamServerEnv+"="+sock)
			srv.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.Process.Kill(); _ = srv.Wait() })
			if !waitFile(t, sock) {
				return
			}
			if err := os.Chmod(sock, 0o777); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
				t.Fatal(err)
			}
			actx, err := attestation.NewContext("redteam-server", []attestation.Attestor{},
				attestation.WithContext(context.Background()), attestation.WithWorkingDir(ws),
				attestation.WithHashes(defaultHashes()),
				attestation.WithCachePatternOptions(attestation.CachePatternOptions{DisableSystemQuery: true}))
			if err != nil {
				t.Fatal(err)
			}
			script := redteamClientEnv + "='" + sock + "|" + dep + "' '" + self + "' -test.run='^$'"
			rc := New(WithCommand([]string{"/bin/sh", "-c", script}), WithTracing(true), WithSilent(true))
			if err := rc.Attest(actx); err != nil {
				t.Fatalf("attest: %v", err)
			}
			if _, ok := rc.TraceInputs()[dep]; ok {
				return
			}
			var gaps []string
			if rc.Summary != nil && rc.Summary.Coverage != nil {
				for _, g := range rc.Summary.Coverage.Gaps {
					if g.Kind == "untraced-peer-process" {
						return
					}
					gaps = append(gaps, g.Kind)
				}
			}
			redteamLoss(t, "a pre-started server read %s for the step: no material and no gap naming the hand-off (gaps %v)", dep, gaps)
		})
	}
}

// A descendant that detaches (setsid, double fork) and is still running when the command
// exits keeps going after the trace ends. ptrace kills it, so nothing acts untraced
// (TestPtraceKillsDescendantsThatOutliveTheCommand, diagnostics.ptraceDescendantsKilled). eBPF,
// with or without fanotify, let it run: in the matrix (cell ps-late-reader, 6.8, main and the
// cache-read fix) it read the dependency and wrote an output after cilock returned, and the
// coverage carried no gap saying a descendant outlived the trace. A build that backgrounds its
// real work (a daemonised compile server, `cmd &` without wait) attests as a build that did not
// do it. Fixed (#15935): eBPF now kills what the build's fork lineage left running and
// counts it (diagnostics.ebpfDescendantsKilled); a gap named "descendants-outlived-trace"
// would also pass.
func TestDescendantThatOutlivesTheCommandDoesNotActUntraced(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Geteuid() != 0 {
		t.Skip("tracing needs root")
	}
	lateScript := func(dep, late string) string {
		return "(setsid sh -c 'sleep 1; cat \"" + dep + "\" > \"" + late + "\"' </dev/null >/dev/null 2>&1 &)"
	}
	// The control: untraced, the same script must produce late.out, or a
	// missing late.out below says nothing about the tracer (no setsid, a
	// failed write).
	{
		dir := t.TempDir()
		dep, late := filepath.Join(dir, "dep"), filepath.Join(dir, "late.out")
		if err := os.WriteFile(dep, []byte("x\n"), 0o444); err != nil { //nolint:gosec // read-only
			t.Fatal(err)
		}
		if out, err := exec.Command("/bin/sh", "-c", lateScript(dep, late)).CombinedOutput(); err != nil {
			t.Fatalf("control: %v: %s", err, out)
		}
		if !waitFor(late) {
			t.Fatalf("control: the untraced survivor never wrote %s; the traced cases would prove nothing", late)
		}
	}
	for _, tc := range []struct{ name, mode, fanotify string }{
		{"ptrace", traceModeNamePtrace, "off"},
		{"ebpf", "ebpf", "off"},
		{"ebpf+fanotify", "ebpf", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useTraceMode(t, tc.mode)
			t.Setenv(EnvVarFanotify, tc.fanotify)
			base := t.TempDir()
			if err := os.Chmod(base, 0o755); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
				t.Fatal(err)
			}
			ws := filepath.Join(base, "ws")
			if err := os.MkdirAll(ws, 0o777); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
				t.Fatal(err)
			}
			dep := filepath.Join(base, "dep.whl")
			if err := os.WriteFile(dep, []byte("read by a descendant after the command exits\n"), 0o444); err != nil { //nolint:gosec // read-only
				t.Fatal(err)
			}
			late := filepath.Join(ws, "late.out")
			script := lateScript(dep, late)
			actx, err := attestation.NewContext("redteam-late", []attestation.Attestor{},
				attestation.WithContext(context.Background()), attestation.WithWorkingDir(ws),
				attestation.WithHashes(defaultHashes()),
				attestation.WithCachePatternOptions(attestation.CachePatternOptions{DisableSystemQuery: true}))
			if err != nil {
				t.Fatal(err)
			}
			rc := New(WithCommand([]string{"/bin/sh", "-c", script}), WithTracing(true), WithSilent(true))
			if err := rc.Attest(actx); err != nil {
				t.Fatalf("attest: %v", err)
			}
			traceEnded := time.Now()
			// A tracer that waits for (or follows) the survivor and records its read has
			// covered it, whenever late.out appears.
			if _, ok := rc.TraceInputs()[dep]; ok {
				return
			}
			deadline := time.Now().Add(6 * time.Second)
			for time.Now().Before(deadline) {
				if _, err := os.Stat(late); err == nil {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			fi, err := os.Stat(late)
			if err != nil {
				// The control shows the script works, so the survivor was
				// ended. ptrace says it did that.
				if tc.mode == traceModeNamePtrace && (rc.Summary == nil || rc.Summary.Diagnostics.PtraceDescendantsKilled == 0) {
					t.Fatalf("late.out never appeared yet ptrace killed no descendant: the survivor did not start")
				}
				if tc.mode == "ebpf" && (rc.Summary == nil || rc.Summary.Diagnostics.EBPFDescendantsKilled == 0) {
					t.Fatalf("late.out never appeared yet eBPF killed no descendant: the survivor did not start")
				}
				return
			}
			var gaps []string
			if rc.Summary != nil && rc.Summary.Coverage != nil {
				for _, g := range rc.Summary.Coverage.Gaps {
					if g.Kind == "descendants-outlived-trace" {
						return
					}
					gaps = append(gaps, g.Kind)
				}
			}
			when := "after the trace ended"
			if fi.ModTime().Before(traceEnded) {
				when = "while the trace ran, unrecorded"
			}
			redteamLoss(t, "a descendant read %s (no material) and wrote %s %s, and no gap names it (gaps %v)", dep, late, when, gaps)
		})
	}
}

// A build step that chroots (a chroot builder, a test harness jail, mock/pbuilder run from the
// step) and reads a file inside the jail: eBPF without fanotify records the path as the tracee
// sees it (/x/dep.whl) and then hashes that path from cilock's own root. When a different file
// sits there, the material is signed with the bytes of a file the build never read, and the
// dependency it did read is gone. Measured by the matrix on 6.8 (cell ps-chroot-decoy, main and
// the cache-read fix): ptrace records /jail/dep.whl with the dependency's digest, eBPF+fanotify
// the dependency's digest, eBPF alone /dep.whl with the decoy's digest. Without a decoy (cell
// ps-chroot) the same read is lost behind opens-unhashed 5 runs in 8 (#15947).
//
// The forge (Firecracker, -test.count=30) measured the decoy's digest as the material in 29
// runs of 30 on 6.8 and 27 of 30 on 5.15 with eBPF alone. The path fallback now hashes a file
// only if it is the one the open reached, so the decoy check fails outright and is never
// pinned. The read itself is still lost when the reader exits before the capture pool or the
// fallback reaches /proc/<pid>/root: an unhashed open, which redteamPins holds. A loss that is
// not even an unhashed open fails outright.
func TestReadInsideAChrootIsNotBoundToTheOutsideFile(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Geteuid() != 0 {
		t.Skip("chroot and tracing need root")
	}
	// The build calls chroot, which needs CAP_SYS_CHROOT: a traced build under
	// a root tracer has it only when the operator keeps it.
	t.Setenv(traceeUserEnv, traceeUserInherit)
	for _, tc := range []struct{ name, mode, fanotify string }{
		{"ptrace", traceModeNamePtrace, "off"},
		{"ebpf", "ebpf", "off"},
		{"ebpf+fanotify", "ebpf", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useTraceMode(t, tc.mode)
			t.Setenv(EnvVarFanotify, tc.fanotify)
			base := t.TempDir()
			if err := os.Chmod(base, 0o755); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
				t.Fatal(err)
			}
			ws := filepath.Join(base, "ws")
			dir := filepath.Join(base, "x")
			for _, d := range []string{ws, dir} {
				if err := os.MkdirAll(d, 0o777); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
					t.Fatal(err)
				}
			}
			dep := filepath.Join(dir, "dep.whl")
			decoy := []byte("decoy: the file outside the jail, never read by the build\n")
			if err := os.WriteFile(dep, decoy, 0o444); err != nil { //nolint:gosec // read-only
				t.Fatal(err)
			}
			// The jail is a plain directory holding a static reader and <jail>/<base>/x/dep.whl,
			// the dependency: inside the jail, <base>/x/dep.whl is the dependency; outside, the
			// same path is the decoy. No mounts, so t.TempDir's cleanup is safe.
			jail := filepath.Join(base, "jail")
			inner := filepath.Join(jail, dir)
			if err := os.MkdirAll(inner, 0o755); err != nil { //nolint:gosec // readable by the tracee
				t.Fatal(err)
			}
			reader := redteamStaticC(t, jail, "reader", redteamReaderC)
			real := []byte("the dependency inside the jail, the bytes the build read\n")
			if err := os.WriteFile(filepath.Join(inner, "dep.whl"), real, 0o444); err != nil { //nolint:gosec // read-only
				t.Fatal(err)
			}
			hex256 := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
			realSum, decoySum := hex256(real), hex256(decoy)

			actx, err := attestation.NewContext("redteam-chroot-step", []attestation.Attestor{},
				attestation.WithContext(context.Background()), attestation.WithWorkingDir(ws),
				attestation.WithHashes(defaultHashes()),
				attestation.WithCachePatternOptions(attestation.CachePatternOptions{DisableSystemQuery: true}))
			if err != nil {
				t.Fatal(err)
			}
			script := "chroot '" + jail + "' /" + filepath.Base(reader) + " '" + dep + "'"
			rc := New(WithCommand([]string{"/bin/sh", "-c", script}), WithTracing(true), WithSilent(true))
			if err := rc.Attest(actx); err != nil {
				t.Fatalf("attest: %v", err)
			}
			var gotReal bool
			for p, in := range rc.TraceInputs() {
				switch in.Digest["sha256"] {
				case decoySum:
					// Never pinned: a digest of the wrong file is worse than any loss.
					t.Errorf("material %s carries the digest of the file OUTSIDE the jail, which the build never read", p)
				case realSum:
					gotReal = true
				}
			}
			if !gotReal {
				var seen []string
				gap := false
				for _, pi := range rc.Processes {
					if strings.Contains(pi.Cmdline, "reader") || strings.Contains(pi.Program, "reader") {
						var names []string
						for p := range pi.OpenedFiles {
							names = append(names, p)
						}
						for _, u := range pi.UnhashedOpens {
							names = append(names, u.Path+"(unhashed)")
						}
						seen = append(seen, fmt.Sprintf("pid %d %q opened %v", pi.ProcessID, pi.Program, names))
					}
					for p, d := range pi.OpenedFiles {
						if strings.HasSuffix(p, "dep.whl") {
							seen = append(seen, fmt.Sprintf("%s=%v", p, d))
						}
					}
					for _, u := range pi.UnhashedOpens {
						if strings.HasSuffix(u.Path, "dep.whl") {
							gap = true
							seen = append(seen, fmt.Sprintf("%s unhashed (%s)", u.Path, u.Reason))
						}
					}
				}
				if !gap {
					// Not even an unhashed open: the read vanished from the attestation.
					t.Errorf("the dependency read inside the chroot is no material and no unhashed open (opens: %v)", seen)
					return
				}
				redteamLoss(t, "the dependency read inside the chroot is no material, an unhashed open (opens of it: %v)", seen)
			}
		})
	}
}

// redteamReaderC reads its argument to the end with open(2) and read(2), and nothing else: a
// static binary that runs in a jail with no libc.
const redteamReaderC = `
#include <fcntl.h>
#include <unistd.h>
int main(int c, char **v) {
  int fd = open(v[1], O_RDONLY);
  if (fd < 0) return 1;
  char b[65536];
  while (read(fd, b, sizeof b) > 0) {}
  return 0;
}
`

// redteamStaticC compiles source into a static binary in dir, with flags after the source. The
// host cc (gcc, clang) links static glibc; the kernel matrix's pinned zig cc refuses -static for
// a glibc target, so it gets a musl one. Neither working is a failure, not a skip.
func redteamStaticC(t *testing.T, dir, name, source string, flags ...string) string {
	t.Helper()
	src := filepath.Join(dir, name+".c")
	bin := filepath.Join(dir, name)
	if err := os.WriteFile(src, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	var outs []string
	for _, extra := range [][]string{nil, {"-target", arch + "-linux-musl"}} {
		args := append(append([]string{"-O0", "-static", "-o", bin, src}, flags...), extra...)
		out, err := exec.Command("cc", args...).CombinedOutput() //nolint:gosec // the test's own source
		if err == nil {
			return bin
		}
		outs = append(outs, fmt.Sprintf("cc %v: %v: %s", args, err, out))
	}
	t.Fatalf("compile a static %s: %s", name, strings.Join(outs, "; "))
	return ""
}
