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
	cause   string // the ringbuf_drops cause (RingbufDropCauses) the drop lands in
}{
	{"openat kretprobe", "openat", 1, "ring-open"},
	// Execs are emitted at tp_btf/sched_process_exec, which fires only for an
	// exec that succeeded (the entry kprobe is attached only where the
	// tracepoint cannot be), so this exec must succeed to reach the site.
	{"exec (tp_btf/sched_process_exec, or kprobe_execve)", "execve", 1, "ring-exec"},
	{"kprobe_unlinkat", "unlinkat", 1, "ring-fileop"},
	{"kprobe_renameat2", "renameat2", 1, "ring-fileop"},
	{"kprobe_fchmodat", "fchmodat", 1, "ring-fileop"},
	{"security event (dup3)", "dup3", 1, "ring-other"},
	{"kprobe_write", "write", 1, "ring-write"},
	{"kprobe_socket", "socket", 1, "ring-net"},
	{"kprobe_bind (connect_or_bind)", "bind", 1, "ring-net"},
	{"kretprobe_connect", "connect", 2, "ring-net"},
	{"security_socket_sendmsg (DNS)", "dns", 1, "ring-net"},
	// A non-DNS send is deduplicated per process only after the ring took
	// it, so on a full ring every call is a counted drop, not a silent skip.
	{"security_socket_sendmsg (deduplicated)", "udp", 1, "ring-net"},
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
	hasCaps, capEff := requireBPF(t)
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
		before, beforeBy := drops(t, c), dropCausesOf(t, c)
		h.run(t, p.op, calls)
		got := drops(t, c) - before
		want := uint64(calls * p.perCall) //nolint:gosec // small constants
		if got < want {
			t.Errorf("%s: %d %s calls on a full ring moved ringbuf_drops[0] by %d, want >= %d",
				p.site, calls, p.op, got, want)
		}
		if gotBy := dropCausesOf(t, c)[p.cause] - beforeBy[p.cause]; gotBy < want {
			t.Errorf("%s: %d %s calls on a full ring moved cause %s by %d, want >= %d",
				p.site, calls, p.op, p.cause, gotBy, want)
		}
	}
	assertCausesSumToTotal(t, c)
}

// TestStashSaturation_EveryUnstashedCallIsCounted fills the entry-to-exit
// stashes from userspace, as 1,024 concurrent pending calls would, and then
// drives each call whose kprobe stashes. A call the stash cannot hold is lost
// at its kretprobe, so its kprobe must count it in ringbuf_drops[0]; before
// the review of #13510 the insertion's result was ignored and these calls
// vanished with the counter unmoved.
func TestStashSaturation_EveryUnstashedCallIsCounted(t *testing.T) {
	if os.Getenv(dropSiteHelperEnv) != "" {
		t.Skip("helper process")
	}
	hasCaps, capEff := requireBPF(t)
	// The openat stash is the kretprobe rank's; the fexit rank keeps no stash.
	t.Setenv(openCaptureEnv, "3")
	c, err := Open()
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	defer c.Close()
	if err := c.BootstrapRoot(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableFilter(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fileop_stash", "openat_stash_map"} {
		m, ok := c.coll.Maps[name]
		if !ok {
			t.Fatalf("map %s missing from the object", name)
		}
		val := make([]byte, m.ValueSize())
		for i := uint32(0); i < m.MaxEntries(); i++ {
			key := uint64(1)<<63 | uint64(i) // no task's pid_tgid
			if err := m.Put(key, val); err != nil {
				t.Fatalf("fill %s: %v", name, err)
			}
		}
	}
	h := startDropSiteHelper(t)
	const calls = 50
	for _, op := range []string{"unlinkat", "renameat2", "fchmodat", "openat"} {
		before, beforeStash := drops(t, c), dropCausesOf(t, c)["stash-full"]
		h.run(t, op, calls)
		if got := drops(t, c) - before; got < calls {
			t.Errorf("%d %s calls with a full stash moved ringbuf_drops[0] by %d, want >= %d", calls, op, got, calls)
		}
		if got := dropCausesOf(t, c)["stash-full"] - beforeStash; got < calls {
			t.Errorf("%d %s calls with a full stash moved cause stash-full by %d, want >= %d", calls, op, got, calls)
		}
	}
	assertCausesSumToTotal(t, c)
}

// TestPathIdentityIsNeverLeftWithoutAMutation drives fentry/security_path_chmod
// through fchmod(2), which no mutation kprobe stashes. Before the review of
// #13510 each such call left an identity in pathop_ident_stash that nothing
// consumed; 1,024 tasks doing it filled the map, and every later mutation's
// identity insert failed, so it was dropped as unverified. Then a real
// mutation must still leave nothing behind once it has returned.
func TestPathIdentityIsNeverLeftWithoutAMutation(t *testing.T) {
	if os.Getenv(dropSiteHelperEnv) != "" {
		t.Skip("helper process")
	}
	hasCaps, capEff := requireBPF(t)
	c, err := Open()
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	defer c.Close()
	if c.PathIdentityHooks() == 0 {
		t.Skip("no fentry/security_path_* hook attached on this kernel")
	}
	if err := c.BootstrapRoot(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableFilter(); err != nil {
		t.Fatal(err)
	}
	m, ok := c.coll.Maps["pathop_ident_stash"]
	if !ok {
		t.Fatal("pathop_ident_stash missing from the object")
	}
	left := func() int {
		n := 0
		var k uint64
		val := make([]byte, m.ValueSize())
		it := m.Iterate()
		for it.Next(&k, &val) {
			n++
		}
		if err := it.Err(); err != nil {
			t.Fatal(err)
		}
		return n
	}
	h := startDropSiteHelper(t)
	h.run(t, "fchmod", 200)
	if n := left(); n != 0 {
		t.Errorf("%d identities left in pathop_ident_stash by fchmod calls no mutation stashed", n)
	}
	h.run(t, "fchmodat", 50) // a stashed mutation (ENOENT: no identity at all)
	if n := left(); n != 0 {
		t.Errorf("%d identities left in pathop_ident_stash after mutations returned", n)
	}
}

func dropCausesOf(t *testing.T, c *Consumer) map[string]uint64 {
	t.Helper()
	by, err := c.RingbufDropCauses()
	if err != nil {
		t.Fatal(err)
	}
	return by
}

// assertCausesSumToTotal: every drop on the events ring has exactly one cause.
func assertCausesSumToTotal(t *testing.T, c *Consumer) {
	t.Helper()
	var sum uint64
	for _, n := range dropCausesOf(t, c) {
		sum += n
	}
	if total := drops(t, c); sum != total {
		t.Errorf("drop causes sum to %d, ringbuf_drops[0] is %d: a drop site bumps no cause, or two", sum, total)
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
	other := &unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}}
	own, err := os.CreateTemp("", "cilock-drop-site-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(own.Name()) }()
	const missing = "/nonexistent-cilock-drop-site"
	ops := map[string]func(){
		"ready":     func() {},
		"openat":    func() { _, _ = unix.Openat(unix.AT_FDCWD, missing, unix.O_RDONLY, 0) },
		"execve":    func() { _ = exec.Command("/bin/true").Run() },
		"unlinkat":  func() { _ = unix.Unlinkat(unix.AT_FDCWD, missing, 0) },
		"renameat2": func() { _ = unix.Renameat2(unix.AT_FDCWD, missing, unix.AT_FDCWD, missing+"2", 0) },
		"fchmodat":  func() { _ = unix.Fchmodat(unix.AT_FDCWD, missing, 0o644, 0) },
		"dup3":      func() { _ = unix.Dup3(devnull, 100, 0) },
		"write":     func() { _, _ = unix.Write(devnull, []byte{0}) },
		"socket":    func() { _, _, _ = unix.RawSyscall(unix.SYS_SOCKET, 9999, unix.SOCK_DGRAM, 0) },
		"bind":      func() { _, _, _ = unix.RawSyscall(unix.SYS_BIND, ^uintptr(0), 0, 0) },
		"connect":   func() { _, _, _ = unix.RawSyscall(unix.SYS_CONNECT, ^uintptr(0), 0, 0) },
		"dns":       func() { _ = unix.Sendto(udp, []byte{0}, 0, dns) },
		"udp":       func() { _ = unix.Sendto(udp, []byte{0}, 0, other) },
		// fchmod reaches fentry/security_path_chmod with no mutation kprobe
		// stashed for it.
		"fchmod": func() { _ = unix.Fchmod(int(own.Fd()), 0o600) },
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
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
}
