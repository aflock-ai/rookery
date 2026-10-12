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

//go:build linux

package ebpf

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// dropSiteHelperEnv marks the re-executed helper process. Read with
// os.Getenv like every CILOCK_* switch in this package; the Viper-only rule
// governs judge-api, not the public rookery subtree (see requirePrivilegedEnv).
const dropSiteHelperEnv = "CILOCK_EBPF_DROP_SITE_HELPER"

// dropSiteProbes names each bpf_ringbuf_output site on the `events` ring by
// the syscall that reaches it, and how many emissions one call makes. A
// connect(2) passes the connect kprobe AND the connect kretprobe, so it is
// the probe for the kretprobe site: the kprobe alone yields one drop per
// call, and only both sites counting yield two. (Adapted from ti1's version
// on the closed duplicate #12544, whose sites were emit_* helpers; here each
// site is the direct call inside the named probe.)
var dropSiteProbes = []struct {
	site    string // the probe whose bpf_ringbuf_output is exercised
	op      string
	perCall int
}{
	{"openat kretprobe", "openat", 1},
	{"kprobe_execve", "execve", 1},
	{"kprobe_unlinkat", "unlinkat", 1},
	{"kprobe_renameat2", "renameat2", 1},
	{"kprobe_fchmodat", "fchmodat", 1},
	{"security event (dup3)", "dup3", 1},
	{"kprobe_write", "write", 1},
	{"kprobe_socket", "socket", 1},
	{"kprobe_bind (connect_or_bind)", "bind", 1},
	{"kretprobe_connect", "connect", 2},
	{"udp_sendmsg (DNS)", "dns", 1},
}

// TestRingbufDropSites_EveryEmissionOnAFullRingIsCounted loads the real BPF
// object with a one-page `events` ring, lets a watched helper fill it, never
// drains it, and then drives each emission site in turn. With the ring full
// every emission fails, so each site must move ringbuf_drops[0] by at least
// one per emission. A site that discards bpf_ringbuf_output's return moves it
// by nothing (#12493): on the tree before #12542 ten of the eleven sites
// failed this test at delta 0; after it all eleven pass.
//
// Needs CAP_BPF or CAP_SYS_ADMIN and a kernel the embedded object loads on;
// skipped otherwise, or failed under CILOCK_EBPF_REQUIRE_PRIVILEGED (#12507).
func TestRingbufDropSites_EveryEmissionOnAFullRingIsCounted(t *testing.T) {
	if os.Getenv(dropSiteHelperEnv) != "" {
		t.Skip("helper process")
	}
	hasCaps, capEff := bpfLoadCapabilities()
	if !hasCaps {
		skipOrFailUnprivileged(t, "runner lacks CAP_SYS_ADMIN and CAP_BPF+CAP_PERFMON ("+capEff+")")
	}
	t.Setenv("CILOCK_EBPF_EVENTS_RINGBUF_BYTES", "4096")
	c, err := Open()
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	defer c.Close()

	// Watch this process's children the way cilock watches its tracee: the
	// sentinel records our kernel-global tgid, so the helper matches in any
	// PID namespace (a container's local pid would never match).
	if err := c.BootstrapRoot(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableFilter(); err != nil {
		t.Fatal(err)
	}
	h := startDropSiteHelper(t)

	// Fill the ring. The openat site counted its drops before #12542, so a
	// non-zero counter here proves an openat record no longer fits, on
	// either tree.
	for i := 0; ; i++ {
		h.run(t, "openat", 64)
		if d := drops(t, c); d > 0 {
			break
		}
		if i == 50 {
			t.Fatal("ring never filled: 3200 openat calls left ringbuf_drops[0] at 0")
		}
	}

	// An openat record no longer fits, but a smaller record still might: top
	// the ring up with every kind until none of them fits either.
	for _, p := range dropSiteProbes {
		h.run(t, p.op, 64)
	}

	const calls = 200
	for _, p := range dropSiteProbes {
		before := drops(t, c)
		h.run(t, p.op, calls)
		got := drops(t, c) - before
		want := uint64(calls * p.perCall) //nolint:gosec // small constants
		if got < want {
			t.Errorf("%s: %d %s calls on a full ring moved ringbuf_drops[0] by %d, want >= %d",
				p.site, calls, p.op, got, want)
		}
	}
}

func drops(t *testing.T, c *Consumer) uint64 {
	t.Helper()
	d, _, err := c.RingbufDrops()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

type dropSiteHelper struct {
	in  io.Writer
	out *bufio.Reader
}

func startDropSiteHelper(t *testing.T) *dropSiteHelper {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestDropSiteHelperProcess$") //nolint:gosec // re-exec of this test binary
	cmd.Env = append(os.Environ(), dropSiteHelperEnv+"=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
	h := &dropSiteHelper{in: in, out: bufio.NewReader(out)}
	h.run(t, "ready", 0)
	return h
}

func (h *dropSiteHelper) run(t *testing.T, op string, n int) {
	t.Helper()
	if _, err := fmt.Fprintf(h.in, "%s %d\n", op, n); err != nil {
		t.Fatal(err)
	}
	line, err := h.out.ReadString('\n')
	if err != nil {
		t.Fatalf("helper %s: %v", op, err)
	}
	if strings.TrimSpace(line) != "ok" {
		t.Fatalf("helper %s: %s", op, line)
	}
}

// TestDropSiteHelperProcess is the watched process. It runs only when
// re-executed by the test above, and makes exactly the syscalls it is told
// to, so the drop counter moves for the site under test. Every call fails or
// is a no-op: the kprobes fire on syscall entry regardless.
func TestDropSiteHelperProcess(t *testing.T) {
	if os.Getenv(dropSiteHelperEnv) == "" {
		t.Skip("run by TestRingbufDropSites_EveryEmissionOnAFullRingIsCounted")
	}
	devnull, err := unix.Open("/dev/null", unix.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	udp, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	dns := &unix.SockaddrInet4{Port: 53, Addr: [4]byte{127, 0, 0, 1}}
	const missing = "/nonexistent-cilock-drop-site"
	ops := map[string]func(){
		"ready":     func() {},
		"openat":    func() { _, _ = unix.Openat(unix.AT_FDCWD, missing, unix.O_RDONLY, 0) },
		"execve":    func() { _ = unix.Exec(missing, []string{missing}, nil) },
		"unlinkat":  func() { _ = unix.Unlinkat(unix.AT_FDCWD, missing, 0) },
		"renameat2": func() { _ = unix.Renameat2(unix.AT_FDCWD, missing, unix.AT_FDCWD, missing+"2", 0) },
		"fchmodat":  func() { _ = unix.Fchmodat(unix.AT_FDCWD, missing, 0o644, 0) },
		"dup3":      func() { _ = unix.Dup3(devnull, 100, 0) },
		"write":     func() { _, _ = unix.Write(devnull, []byte{0}) },
		"socket":    func() { _, _, _ = unix.RawSyscall(unix.SYS_SOCKET, 9999, unix.SOCK_DGRAM, 0) },
		"bind":      func() { _, _, _ = unix.RawSyscall(unix.SYS_BIND, ^uintptr(0), 0, 0) },
		"connect":   func() { _, _, _ = unix.RawSyscall(unix.SYS_CONNECT, ^uintptr(0), 0, 0) },
		"dns":       func() { _ = unix.Sendto(udp, []byte{0}, 0, dns) },
	}
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		op, ok := ops[f[0]]
		if !ok || len(f) != 2 {
			fmt.Printf("bad command %q\n", sc.Text())
			continue
		}
		n, _ := strconv.Atoi(f[1])
		for i := 0; i < n; i++ {
			op()
		}
		fmt.Println("ok")
	}
}
