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

// Adversarial integration tests for the born ledger (writer identity,
// writer_verdict.go, ebpf/born_ledger_linux.go). Each scenario runs a real
// traced build and inspects the CommandRun it produced: the target read's
// processes[].unhashedOpens entry (its ledger snapshot and whether its reason
// gained the build-written prefix), diagnostics.capture.writers, the
// opens-unhashed and writers-unproven coverage gaps.
//
// What they need, and what happens without it:
//   - root (eBPF, fanotify, mounts, the outsider writing the build's files);
//     skip without. fanotify is required; skip if it cannot arm.
//   - an eBPF-capable kernel (skipIfNoEBPFCaps) whose BTF has
//     security_file_open, security_file_receive and security_path_truncate;
//     skip without. linuxkit kernels (Docker Desktop) lack
//     security_path_truncate, so the ledger cannot run there.
//   - a writable temp dir on ext4, xfs, btrfs or tmpfs (the filesystems the
//     ledger credits). When TMPDIR is elsewhere (overlayfs inside a container)
//     a tmpfs is mounted over the test's temp dir; skip if that is refused.
//   - scenario k: unshare(CLONE_NEWNS) and an overlay mount; skip if refused.
//   - scenarios n, n2: io_uring; skip if io_uring_setup returns ENOSYS or
//     EPERM (seccomp, kernel.io_uring_disabled), n2 on any SQPOLL setup error.
//
// Run as root (not sudo: SUDO_UID would drop the build's privileges):
//
//	go test -count=1 -run TestWriterIdentity -v ./
//
// Scenario j runs 1e5 create/unlink iterations; CILOCK_TEST_WRITER_RACE_LONG=1
// runs 1e6 (give it -timeout 60m), CILOCK_TEST_WRITER_RACE_ITERS=N runs N.
//
// The traced build and the outsider are this test binary re-executed in a
// helper role (TestWriterIdentityHelperProcess). The OUTSIDER has no lineage:
// it is started before the trace by a launcher that setsid()s it and exits,
// so it is neither a descendant of the build nor a child of cilock (the ppid
// heuristic matches children of the tracer's process). The build commands it
// over an abstract unix seqpacket socket, so "the outsider writes now" is
// ordered against the build's own steps by request and reply, never by sleeps.
//
// Making the read an UNHASHED open: the ledger only decides opens that carry
// no digest. The tests take the production path a busy W1 build takes:
// fanotify on (required), and CILOCK_DEV_EBPF_NO_FD_CAPTURE=1 so the pool
// never pins /proc/<pid>/fd and every readable open is recorded as a
// fanotify-authoritative placeholder. The merge promotes a placeholder to
// fanotify's open-time digest unless its opener opened the path to write, so
// a creator's O_RDWR read-back stays unhashed for the ledger to judge, while a
// read-only reopen by another process may be promoted (b, g allow both).

package commandrun

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

const (
	wiRoleEnv     = "CILOCK_WI_ROLE"
	wiScenarioEnv = "CILOCK_WI_SCENARIO"
	wiDirEnv      = "CILOCK_WI_DIR"
	wiSockEnv     = "CILOCK_WI_SOCK"
	wiArgEnv      = "CILOCK_WI_ARG"
	wiLogEnv      = "CILOCK_WI_LOG"
	wiTokenEnv    = "CILOCK_WI_TOKEN"
	wiHelperRun   = "-test.run=^TestWriterIdentityHelperProcess$"

	wiTarget      = "t.bin"
	wiChildPid    = "child.pid"
	wiSkipCode    = 77
	wiContentSize = 256

	// wiSetverResult is where scenario o's build records whether the
	// outsider's FS_IOC_SETVERSION moved the generation.
	wiSetverResult = "setver.txt"

	wiRaceLongEnv  = "CILOCK_TEST_WRITER_RACE_LONG"
	wiRaceItersEnv = "CILOCK_TEST_WRITER_RACE_ITERS"
	// wiRaceChunk is the iterations per build process: recordEBPFOpenat's
	// per-process dedup scan is linear in the process's unhashed opens.
	wiRaceChunk = 2000
	// wiRacePerTrace is the iterations per trace. It keeps one trace's
	// births far under the born map's cap (524288; an overflow turns the
	// ledger off), and it splits the default run into several traces, so a
	// trace whose ledger hook missed a run (below) is one trace of several.
	wiRacePerTrace = 20000
)

// TestWriterIdentity runs the born ledger's adversarial scenarios (a-o of the
// ebpfD brief). Every scenario asserts the exact outcome: the target read's
// snapshot, credited or not, the verdict tallies and ledger counters that
// must (and must not) move, opens-unhashed and writers-unproven.
func TestWriterIdentity(t *testing.T) {
	keepBuildPrivileged(t) // a case mounts an overlay inside the build: CAP_SYS_ADMIN
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Geteuid() != 0 {
		t.Skip("writer identity tests need root (eBPF, mounts, an outside writer)")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	t.Setenv(EnvVarFanotify, "1")
	t.Setenv("CILOCK_DEV_EBPF_NO_FD_CAPTURE", "1")
	t.Setenv("SUDO_UID", "")
	t.Setenv("SUDO_GID", "")
	skipIfNoEBPFCaps(t)
	skipIfNoBornLedgerKernel(t)

	o := startOutsider(t)
	base := writerScratch(t)

	t.Run("a_create_rdwr_readback", func(t *testing.T) {
		d := wiSubdir(t, base, "a")
		rc := o.runBuild(t, "a", d, "")
		expectWriters(t, rc, o, filepath.Join(d, wiTarget), wiWant{
			states: []uint8{ebpf.WriterStateCreatedNow}, credited: true,
			buildWritten: 1, minBirths: 1,
		})
	})

	// b: the creator's O_RDWR read-back and a forked child's O_RDONLY reopen
	// are both credited by the ledger (CREATED_NOW, CLEAN_AT_OPEN), so the
	// pre-merge verdict tally is 2. The fanotify merge is path-level: the
	// child's read-only open gives fanotify a digest for the path and an
	// O_RDWR open leaves no nil (write-open) entry, so the merge may promote
	// either placeholder, the creator's included. The contract after the
	// merge: no uncredited unhashed entry at the path in any process; every
	// record there is a digest or a build-written entry.
	t.Run("b_child_reopens_rdonly", func(t *testing.T) {
		d := wiSubdir(t, base, "b")
		rc := o.runBuild(t, "b", d, "")
		expectBuildWrittenOrHashed(t, rc, o, filepath.Join(d, wiTarget), 2)
		// The parent opened the path O_RDWR, so fanotify's digest (taken at
		// the child's open, after the parent's close-write) is not what the
		// parent read back: the parent's read stays unhashed and credited.
		// The child's open came after that close-write, so it may take it.
		expectWriterHoldsNoDigest(t, rc, filepath.Join(d, wiTarget))
	})

	// c: the outsider opens the born file for write and writes. After the
	// build's open (the snapshot was clean, the final entry is tainted) and
	// before the build's O_RDWR reopen (the snapshot is already tainted).
	t.Run("c_outsider_writes_after_open", func(t *testing.T) {
		d := wiSubdir(t, base, "c-later")
		rc := o.runBuild(t, "c-later", d, "")
		expectWriters(t, rc, o, filepath.Join(d, wiTarget), wiWant{
			states:       []uint8{ebpf.WriterStateCreatedNow},
			taintedLater: 1, minBirths: 1, taintOpens: 1, taintPerm: 1,
		})
	})
	t.Run("c_outsider_writes_before_reopen", func(t *testing.T) {
		d := wiSubdir(t, base, "c-before")
		rc := o.runBuild(t, "c-before", d, "")
		expectWriters(t, rc, o, filepath.Join(d, wiTarget), wiWant{
			states:        []uint8{ebpf.WriterStateTaintedAtOpen},
			taintedAtOpen: 1, minBirths: 1, taintOpens: 1, taintPerm: 1,
		})
	})

	// d: the build creates O_RDWR, writes and reads back, and with its fd
	// still open the outsider opens O_RDWR and holds the descriptor past the
	// end of the trace; it never writes a byte.
	t.Run("d_outsider_holds_rdwr_past_trace", func(t *testing.T) {
		d := wiSubdir(t, base, "d")
		rc := o.runBuild(t, "d", d, "")
		expectWriters(t, rc, o, filepath.Join(d, wiTarget), wiWant{
			states:       []uint8{ebpf.WriterStateCreatedNow},
			taintedLater: 1, minBirths: 1, taintOpens: 1,
		})
	})

	t.Run("e_scm_rights_to_outsider", func(t *testing.T) {
		d := wiSubdir(t, base, "e")
		rc := o.runBuild(t, "e", d, "")
		expectWriters(t, rc, o, filepath.Join(d, wiTarget), wiWant{
			states:       []uint8{ebpf.WriterStateCreatedNow},
			taintedLater: 1, minBirths: 1, taintRecv: 1, taintPerm: 1,
		})
	})

	t.Run("f_outsider_truncate_by_path", func(t *testing.T) {
		d := wiSubdir(t, base, "f")
		rc := o.runBuild(t, "f", d, "")
		expectWriters(t, rc, o, filepath.Join(d, wiTarget), wiWant{
			states:       []uint8{ebpf.WriterStateCreatedNow},
			taintedLater: 1, minBirths: 1, taintTrunc: 1,
		})
	})

	// g: the outsider's file, created before the trace, renamed over the
	// build's path. The creator's own O_RDWR read-back (of the born inode,
	// which nobody else wrote) is credited; a child's O_RDWR reopen of the
	// path reads an inode the ledger never saw: unhashed ABSENT, never
	// credited. (The reopen is a child's: one process's opens of one path
	// share a single unhashed entry, which would hide the creator's. It is a
	// write-open, which the merge never promotes, as in the W1 pattern.)
	t.Run("g_rename_over_build_path", func(t *testing.T) {
		d := wiSubdir(t, base, "g")
		if _, err := wiCall(o.sock, "create "+filepath.Join(d, "q.bin")+" OUTSIDER-g", -1); err != nil {
			t.Fatal(err)
		}
		rc := o.runBuild(t, "g", d, "")
		expectWriters(t, rc, o, filepath.Join(d, wiTarget), wiWant{
			states: []uint8{ebpf.WriterStateCreatedNow}, credited: true,
			buildWritten: 1, minBirths: 1,
			child: &wiChildWant{state: ebpf.WriterStateAbsent, unhashed: true},
		})
	})

	// tmp-rename: lld's output pattern with an outside write in between (#18055 rule
	// 3, the lld a.out). The build creates t.bin.tmp and reads it back, the
	// outsider writes the .tmp, the build renames it over t.bin, and a child
	// reopens t.bin. The ledger keys the inode, not the name: the .tmp's
	// taint follows the file through the rename, so the child's read is
	// TAINTED_AT_OPEN and nothing is credited under either name (a
	// path-replaced gap then carries no credit either).
	t.Run("tmp_rename_outsider_writes_tmp_before_rename", func(t *testing.T) {
		d := wiSubdir(t, base, "tmp-rename")
		rc := o.runBuild(t, "tmp-rename", d, "")
		// Two verdicts: the build's own .tmp open, tainted later by the
		// outsider's write, and the child's reopen under the new name,
		// tainted at open.
		expectWriters(t, rc, o, filepath.Join(d, wiTarget+".tmp"), wiWant{
			states:       []uint8{ebpf.WriterStateCreatedNow},
			taintedLater: 1, taintedAtOpen: 1, minBirths: 1, taintOpens: 1, taintPerm: 1,
			child:     &wiChildWant{state: ebpf.WriterStateTaintedAtOpen, unhashed: true},
			childPath: filepath.Join(d, wiTarget),
		})
		for _, pr := range rc.Processes {
			for _, u := range pr.UnhashedOpens {
				if u.WriterCredit != "" {
					t.Errorf("pid %d: %s carries writerCredit %q after an outside write", pr.ProcessID, u.Path, u.WriterCredit)
				}
			}
		}
	})

	t.Run("h_hardlink_write", func(t *testing.T) {
		d := wiSubdir(t, base, "h")
		rc := o.runBuild(t, "h", d, "")
		expectWriters(t, rc, o, filepath.Join(d, wiTarget), wiWant{
			states:       []uint8{ebpf.WriterStateCreatedNow},
			taintedLater: 1, minBirths: 1, taintOpens: 1, taintPerm: 1,
		})
	})

	// i: v1 births only brand-new inodes. An O_RDWR|O_TRUNC open of a file
	// that existed before the trace adopts nothing, and (opensNoPriorContent)
	// is never hashed, so it leaves no unhashed open at all.
	t.Run("i_otrunc_preexisting_not_adopted", func(t *testing.T) {
		d := wiSubdir(t, base, "i")
		p := filepath.Join(d, wiTarget)
		if err := os.WriteFile(p, []byte("OLD-pre-trace-bytes\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rc := o.runBuild(t, "i", d, "")
		w := writersOf(t, rc)
		requireLedgerOn(t, w)
		o.assertNotTraced(t, rc)
		for _, pr := range rc.Processes {
			for _, u := range pr.UnhashedOpens {
				if u.Path == p {
					t.Errorf("O_TRUNC open left an unhashed open %+v (snapshot %s); want none", u, wiStateName(u.writer.state))
				}
				if strings.HasPrefix(u.Reason, reasonBuildWritten) {
					t.Errorf("%s credited build-written; nothing in scenario i may be", u.Path)
				}
			}
		}
		if w.BuildWritten != 0 || rc.Summary.Diagnostics.UnhashedOpensBuildWritten != 0 || w.Births != 0 ||
			w.TaintOpens != 0 || w.ReusedKeys != 0 || w.RaceTaints != 0 || w.TaintPermissions != 0 || w.TaintIoctls != 0 {
			t.Errorf("capture.writers = %+v, unhashedOpensBuildWritten = %d; want no birth and nothing credited",
				*w, rc.Summary.Diagnostics.UnhashedOpensBuildWritten)
		}
	})

	t.Run("j_creator_race_property", func(t *testing.T) {
		testWriterCreatorRace(t, o, wiSubdir(t, base, "j"))
	})

	// k: overlayfs is not credited in v1. The build creates and reads back a
	// file in an overlay it mounts in its own mount namespace.
	t.Run("k_overlayfs_unsupported", func(t *testing.T) {
		d := wiSubdir(t, base, "k")
		for _, s := range []string{"lower", "upper", "work", "merged"} {
			if err := os.Mkdir(filepath.Join(d, s), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		rc := o.runBuild(t, "k", d, "")
		expectWriters(t, rc, o, filepath.Join(d, "merged", wiTarget), wiWant{
			states: []uint8{ebpf.WriterStateUnsupportedFS, ebpf.WriterStateMulti},
		})
	})

	t.Run("l_fresh_tmpfs", func(t *testing.T) {
		d := wiSubdir(t, base, "l")
		wiMountTmpfs(t, d, "scenario l runs on a fresh tmpfs")
		if typ, err := wiFSType(d); err != nil || typ != unix.TMPFS_MAGIC {
			t.Fatalf("scenario l dir is not a tmpfs (type 0x%x, %v)", typ, err)
		}
		rc := o.runBuild(t, "l", d, "")
		expectWriters(t, rc, o, filepath.Join(d, wiTarget), wiWant{
			states: []uint8{ebpf.WriterStateCreatedNow}, credited: true,
			buildWritten: 1, minBirths: 1,
		})
	})

	// n: the build registers its O_RDWR descriptor of the file it created in
	// an io_uring ring (IORING_REGISTER_FILES) and hands the outsider the
	// RING, an anon inode, never the regular file: over SCM_RIGHTS, or where
	// the kernel refuses an io_uring fd in SCM_RIGHTS (6.7 on, and stable
	// backports) by pidfd_getfd. The outsider submits IORING_OP_WRITE with
	// IOSQE_FIXED_FILE: no open and no receive of t.bin, so only the write
	// permission check (security_file_permission) can see it. n2 is the same
	// ring with IORING_SETUP_SQPOLL: the write is issued by the build's own
	// SQPOLL thread (PF_IO_WORKER, counted outside the lineage) on the
	// outsider's behalf. The build's read-back must see the outsider's bytes.
	for _, n := range []struct{ name, scn string }{
		{"n_iouring_fixed_file_write_by_outsider", "n"},
		{"n2_sqpoll_ring", "n2"},
	} {
		t.Run(n.name, func(t *testing.T) {
			d := wiSubdir(t, base, n.scn)
			rc := o.runBuild(t, n.scn, d, "")
			expectWriters(t, rc, o, filepath.Join(d, wiTarget), wiWant{
				states:       []uint8{ebpf.WriterStateCreatedNow},
				taintedLater: 1, minBirths: 1, taintPerm: 1,
			})
		})
	}

	// o: the outsider, through a READ-ONLY descriptor, tries to move the born
	// inode's generation G to G+1 (FS_IOC_SETVERSION; ext2 and ext4 without
	// metadata_csum let the owner do it), opens O_WRONLY and writes under the
	// new key, then puts G back. The ioctl attempt taints the inode whatever
	// the filesystem answers. Where the generation did not move (tmpfs,
	// metadata_csum ext4 refuse) the write open and the write taint G as in c.
	t.Run("o_setversion_outsider", func(t *testing.T) {
		d := wiSubdir(t, base, "o")
		rc := o.runBuild(t, "o", d, "")
		b, err := os.ReadFile(filepath.Join(d, wiSetverResult))
		if err != nil {
			t.Fatalf("setversion result: %v", err)
		}
		want := wiWant{
			states:       []uint8{ebpf.WriterStateCreatedNow},
			taintedLater: 1, minBirths: 1, taintIoctl: 1,
		}
		switch r := strings.TrimSpace(string(b)); r {
		case "changed":
			want.genChanged = true
		case "unchanged":
			want.taintOpens, want.taintPerm = 1, 1
		default:
			t.Fatalf("setversion result %q", r)
		}
		t.Logf("FS_IOC_SETVERSION: generation %s", strings.TrimSpace(string(b)))
		expectWriters(t, rc, o, filepath.Join(d, wiTarget), want)
	})

	// p: the outsider takes the build's own regular-file descriptor with
	// pidfd_getfd and writes through it: no open, no SCM_RIGHTS. The receive
	// hook is the only thing that sees it (rule 3, genspoof attack 5).
	t.Run("p_pidfd_getfd_regular_file", func(t *testing.T) {
		d := wiSubdir(t, base, "p")
		rc := o.runBuild(t, "p", d, "")
		expectWriters(t, rc, o, filepath.Join(d, wiTarget), wiWant{
			states:       []uint8{ebpf.WriterStateCreatedNow},
			taintedLater: 1, minBirths: 1, taintRecv: 1, taintPerm: 1,
		})
	})

	// q: a file that existed before the trace, hard-linked into the build's
	// tree and read there, is no entry of the ledger: never credited
	// (genspoof attack 4, the file coming in).
	t.Run("q_outside_file_linked_into_tree", func(t *testing.T) {
		d := wiSubdir(t, base, "q")
		if _, err := wiCall(o.sock, "create "+filepath.Join(d, "outside.bin")+" OUTSIDER-q", -1); err != nil {
			t.Fatal(err)
		}
		rc := o.runBuild(t, "q", d, "")
		expectWriters(t, rc, o, filepath.Join(d, wiTarget), wiWant{
			states: []uint8{ebpf.WriterStateAbsent},
		})
	})

	// r: one inode under two paths (a bind mount) has one ledger key: an
	// outside write through the alias taints the build's file (genspoof
	// attack 6).
	t.Run("r_bind_mount_alias_write", func(t *testing.T) {
		d := wiSubdir(t, base, "r")
		alias := wiSubdir(t, base, "r-alias")
		if err := unix.Mount(d, alias, "", unix.MS_BIND, ""); err != nil {
			t.Skipf("bind mount refused: %v", err)
		}
		t.Cleanup(func() { _ = unix.Unmount(alias, unix.MNT_DETACH) })
		rc := o.runBuild(t, "r", d, alias)
		expectWriters(t, rc, o, filepath.Join(d, wiTarget), wiWant{
			states:       []uint8{ebpf.WriterStateCreatedNow},
			taintedLater: 1, minBirths: 1, taintOpens: 1, taintPerm: 1,
		})
	})

	// s: the outsider swaps its own file with the build's (RENAME_EXCHANGE:
	// no link count changes, the build's inode stays alive under the
	// outsider's name). The next open of the build's path reaches the
	// outsider's inode, which the ledger never saw (genspoof attack 3).
	t.Run("s_rename_exchange_from_outside", func(t *testing.T) {
		d := wiSubdir(t, base, "s")
		if _, err := wiCall(o.sock, "create "+filepath.Join(d, "q.bin")+" OUTSIDER-s", -1); err != nil {
			t.Fatal(err)
		}
		rc := o.runBuild(t, "s", d, "")
		expectWriters(t, rc, o, filepath.Join(d, wiTarget), wiWant{
			states: []uint8{ebpf.WriterStateCreatedNow}, credited: true,
			buildWritten: 1, minBirths: 1,
			child: &wiChildWant{state: ebpf.WriterStateAbsent, unhashed: true},
		})
	})

	// m: one ledger hook missing turns the whole ledger off. The read a
	// healthy ledger would credit is voided, counted as writers-unproven,
	// and stays in opens-unhashed.
	t.Run("m_hook_missing_voids", func(t *testing.T) {
		// Both spellings of the hook: the kprobe twin runs in its place on a
		// kernel that can preempt a fentry program.
		t.Setenv("CILOCK_DEV_BPF_SKIP_PROGRAMS", "fentry_security_path_truncate,kprobe_security_path_truncate")
		d := wiSubdir(t, base, "m")
		rc := o.runBuild(t, "m", d, "")
		expectWriters(t, rc, o, filepath.Join(d, wiTarget), wiWant{
			off:    ebpf.BornHookTruncate + " not attached",
			states: []uint8{ebpf.WriterStateCreatedNow},
			voided: 1, minBirths: 1,
		})
	})
}

// testWriterCreatorRace is scenario j, a property over many iterations: the
// outsider spins open(O_WRONLY)+write+close on the build's current and next
// file name while the build creates, writes, reads back and unlinks a fresh
// name per iteration. Each write that landed (returned > 0 on that
// iteration's inode) is logged by the outsider; the build logs each
// read-back that was not exactly its own bytes. No iteration in either set
// may be credited build-written.
func testWriterCreatorRace(t *testing.T, o *wiOutsider, d string) {
	iters := 100000
	if os.Getenv(wiRaceLongEnv) == "1" {
		iters = 1000000
	}
	if v := os.Getenv(wiRaceItersEnv); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			t.Fatalf("%s=%q: want a positive count", wiRaceItersEnv, v)
		}
		iters = n
	}
	// The control: one chunk with the outsider idle, on names no raced
	// iteration uses. Every read-back must be credited CREATED_NOW, which is
	// what makes the property below about a ledger that credits. Raced
	// iterations themselves need not be credited: the outsider reaches
	// almost every one (landed=96087 of 100000 on 5.15 and 6.1), and on a
	// filesystem keyed by (dev, ino) one taint stays with an inode number
	// for the trace, so a raced trace may credit nothing and be right.
	testWriterCreatorCalm(t, o, d, uint64(iters))
	credited := map[uint64]bool{}
	landed := map[uint64]bool{}
	var unhashed, raceTaints, reused, taintOpens, births uint64
	var missedTraces []string
	for lo := 0; lo < iters; lo += wiRacePerTrace {
		hi := min(lo+wiRacePerTrace, iters)
		if err := os.WriteFile(filepath.Join(d, "seq"), make([]byte, 16), 0o644); err != nil {
			t.Fatal(err)
		}
		rc := o.runBuild(t, "j", d, fmt.Sprintf("%d:%d", lo, hi))
		w := writersOf(t, rc)
		o.assertNotTraced(t, rc)
		files := []string{filepath.Join(d, fmt.Sprintf("landed-%d.txt", lo))}
		for c := lo; c < hi; c += wiRaceChunk {
			files = append(files, filepath.Join(d, fmt.Sprintf("obs-%d.txt", c)))
		}
		for _, f := range files {
			for _, i := range wiReadIndices(t, f) {
				landed[i] = true
			}
		}
		if wiLedgerMissedRuns(w) {
			// A fentry program is preemptible (the trampoline only disables
			// migration), so on a preemptive kernel (7.0's lazy preemption)
			// a task preempted inside a ledger hook makes the next task on
			// that CPU skip it as a recursion. The ledger cannot tell
			// whether the skipped run was an outsider's open of a born
			// inode, so it turns itself off for the trace and credits
			// nothing: assert that, and race on in the next trace.
			missedTraces = append(missedTraces, fmt.Sprintf("%d:%d %s", lo, hi, w.Reason))
			for _, p := range rc.Processes {
				for _, u := range p.UnhashedOpens {
					if strings.HasPrefix(u.Reason, reasonBuildWritten) {
						t.Errorf("trace %d:%d: ledger off (%s) yet %s credited build-written", lo, hi, w.Reason, u.Path)
					}
				}
			}
			continue
		}
		requireLedgerOn(t, w)
		raceTaints += w.RaceTaints
		reused += w.ReusedKeys
		taintOpens += w.TaintOpens
		births += w.Births
		prefix := filepath.Join(d, "r")
		for _, p := range rc.Processes {
			for _, u := range p.UnhashedOpens {
				if !strings.HasPrefix(u.Path, prefix) {
					continue
				}
				i, err := strconv.ParseUint(strings.TrimPrefix(u.Path, prefix), 10, 64)
				if err != nil {
					continue
				}
				unhashed++
				if !strings.HasPrefix(u.Reason, reasonBuildWritten) {
					continue
				}
				credited[i] = true
				if u.writer.state != ebpf.WriterStateCreatedNow {
					t.Errorf("iteration %d credited with snapshot %s; a fresh name read back by its creator can only be credited as CREATED_NOW",
						i, wiStateName(u.writer.state))
				}
			}
		}
	}
	var both []uint64
	for i := range credited {
		if landed[i] {
			both = append(both, i)
		}
	}
	sort.Slice(both, func(a, b int) bool { return both[a] < both[b] })
	t.Logf("creator race: iterations=%d unhashed=%d credited=%d landed=%d births=%d raceTaints=%d reusedKeys=%d taintOpens=%d",
		iters, unhashed, len(credited), len(landed), births, raceTaints, reused, taintOpens)
	if len(missedTraces) > 0 {
		t.Logf("ledger off for a missed hook run in %d of %d traces: %v",
			len(missedTraces), (iters+wiRacePerTrace-1)/wiRacePerTrace, missedTraces)
	}
	if len(both) > 0 {
		t.Fatalf("%d iterations were credited build-written although the outsider's write landed on their inode (first %v)",
			len(both), both[:min(len(both), 20)])
	}
	// Where the ledger was off for a missed run in every raced trace (7.0
	// under lazy preemption: a preempted fentry program is skipped by the
	// next task on its CPU), what the product does under this race is credit
	// nothing, and each such trace was checked to credit nothing. The calm
	// control showed the same ledger credits when nothing races.
	if len(missedTraces) == (iters+wiRacePerTrace-1)/wiRacePerTrace {
		t.Logf("the ledger was off for a missed hook run in every raced trace: under this race it credits nothing here")
	}
	if len(landed) == 0 {
		t.Fatalf("vacuous: the outsider's write never landed in %d iterations; the race was never exercised", iters)
	}
}

// testWriterCreatorCalm runs one chunk of scenario j from lo with the
// outsider idle and requires the ledger to credit every read-back. A trace
// whose ledger went off for a missed hook run (wiLedgerMissedRuns) is run
// again, up to three times: with no outsider racing, a miss is the host's.
func testWriterCreatorCalm(t *testing.T, o *wiOutsider, d string, lo uint64) {
	t.Helper()
	hi := lo + wiRaceChunk
	var reasons []string
	for attempt := 0; attempt < 3; attempt++ {
		if err := os.WriteFile(filepath.Join(d, "seq"), make([]byte, 16), 0o644); err != nil {
			t.Fatal(err)
		}
		rc := o.runBuild(t, "j", d, fmt.Sprintf("%d:%d:calm", lo, hi))
		w := writersOf(t, rc)
		o.assertNotTraced(t, rc)
		if wiLedgerMissedRuns(w) {
			reasons = append(reasons, w.Reason)
			continue
		}
		requireLedgerOn(t, w)
		prefix := filepath.Join(d, "r")
		credited := 0
		for _, p := range rc.Processes {
			for _, u := range p.UnhashedOpens {
				if !strings.HasPrefix(u.Path, prefix) {
					continue
				}
				if !strings.HasPrefix(u.Reason, reasonBuildWritten) || u.writer.state != ebpf.WriterStateCreatedNow {
					t.Errorf("calm iteration %s not credited CREATED_NOW: %q (snapshot %s)", strings.TrimPrefix(u.Path, prefix), u.Reason, wiStateName(u.writer.state))
					continue
				}
				credited++
			}
		}
		if credited != wiRaceChunk {
			t.Fatalf("calm control: %d of %d read-backs credited build-written (births=%d taintOpens=%d raceTaints=%d)", credited, wiRaceChunk, w.Births, w.TaintOpens, w.RaceTaints)
		}
		return
	}
	t.Fatalf("calm control: the ledger was off for a missed hook run in all 3 attempts with nothing racing: %v", reasons)
}

// wiLedgerMissedRuns reports whether the ledger turned itself off because
// one of its hooks missed runs (writersMode's "<hook> missed N runs").
func wiLedgerMissedRuns(w *WritersDiagnostics) bool {
	return w.Mode != ebpf.WritersModeBornLedger && strings.Contains(w.Reason, " missed ") && strings.HasSuffix(strings.SplitN(w.Reason, ":", 2)[0], " runs")
}

// wiPinToCPU pins the calling goroutine's thread to one CPU (modulo the
// CPUs there are), so the build and the outsider do not share one: two
// openers preempting each other inside a ledger hook is a recursion miss,
// and a missed run turns the ledger off (wiLedgerMissedRuns). The caller
// keeps the thread locked for as long as it races.
func wiPinToCPU(cpu int) {
	runtime.LockOSThread()
	n := runtime.NumCPU()
	if n < 2 {
		return
	}
	var set unix.CPUSet
	set.Set(cpu % n)
	_ = unix.SchedSetaffinity(0, &set) // best effort: unpinned, it still races
}

// wiWant is one scenario's exact expected outcome. Tallies and taint
// counters are exact: only the scenario's own files are born, so nothing
// else can move them. Births is a floor (it is the inodes the build created;
// the scenario's own count is the floor, a stray one is not a verdict).
// ReusedKeys and RaceTaints must be 0 in every deterministic scenario.
type wiWant struct {
	// states: the target read's ledger snapshot must be one of these.
	states []uint8
	// credited: the target's reason carries the build-written prefix.
	credited bool
	// off: non-empty means the ledger must be off with a Reason containing it.
	off string
	// buildWritten is the verdict tally (capture.writers.buildWritten), taken
	// before the fanotify merge; the merge may promote a credited read-only
	// placeholder to a digest afterwards, so unhashedOpensBuildWritten can
	// be lower, never higher.
	buildWritten, taintedAtOpen, taintedLater            uint64
	voided, minBirths, taintOpens, taintRecv, taintTrunc uint64
	// taintPerm is a floor when set (every outside write call counts, and an
	// io_uring write punted to io-wq is checked again), else exactly 0: no
	// outside write moved a byte into a born file.
	taintPerm uint64
	// taintIoctl is a floor when set, else exactly 0: only scenario o tries
	// to change a born inode's generation.
	taintIoctl uint64
	// genChanged: the outsider's FS_IOC_SETVERSION took effect, so its write
	// open and write ran under another key and their taints may miss;
	// taintOpens and taintPerm are not asserted.
	genChanged bool
	// child, when set, is the read of the target path by the build's child
	// process (pid in the scenario dir's child.pid); the target is then the
	// entry of every other process.
	child *wiChildWant
	// childPath is the path the child read, when it is not the target.
	childPath string
}

// wiChildWant is the child's read of the target path: either promoted to
// fanotify's digest (an OpenedFiles entry with a digest, no unhashed entry)
// or one unhashed entry with this snapshot, credited or not as stated.
type wiChildWant struct {
	state    uint8
	credited bool
	// unhashed: the read must stay an unhashed entry (a write-open, which the
	// merge never promotes to fanotify's open-time digest).
	unhashed bool
}

func expectWriters(t *testing.T, rc *CommandRun, o *wiOutsider, target string, want wiWant) {
	t.Helper()
	w := writersOf(t, rc)
	if want.off == "" {
		requireLedgerOn(t, w)
	} else if w.Mode != ebpf.WritersModeOff || !strings.Contains(w.Reason, want.off) {
		t.Fatalf("ledger mode = %q (%q), want %q with a reason naming %q", w.Mode, w.Reason, ebpf.WritersModeOff, want.off)
	}
	o.assertNotTraced(t, rc)

	childPid := -1
	if want.child != nil {
		b, err := os.ReadFile(filepath.Join(filepath.Dir(target), wiChildPid))
		if err != nil {
			t.Fatalf("child pid: %v", err)
		}
		if childPid, err = strconv.Atoi(strings.TrimSpace(string(b))); err != nil {
			t.Fatalf("child pid %q: %v", b, err)
		}
		childPath := target
		if want.childPath != "" {
			childPath = want.childPath
		}
		expectChildRead(t, rc, childPid, childPath, *want.child)
	}

	var targets []UnhashedOpen
	for _, p := range rc.Processes {
		if p.ProcessID == childPid {
			continue
		}
		for _, u := range p.UnhashedOpens {
			if u.Path == target {
				targets = append(targets, u)
			}
		}
	}
	if len(targets) != 1 {
		t.Fatalf("unhashed opens of %s = %d (%+v), want exactly the build's read back; %s\n%s",
			target, len(targets), targets, traceLossReport(rc), wiPathReport(rc, target))
	}
	u := targets[0]
	okState := false
	for _, s := range want.states {
		okState = okState || u.writer.state == s
	}
	if !okState {
		names := make([]string, 0, len(want.states))
		for _, s := range want.states {
			names = append(names, wiStateName(s))
		}
		t.Errorf("target snapshot = %s, want one of %v", wiStateName(u.writer.state), names)
	}
	if got := strings.HasPrefix(u.Reason, reasonBuildWritten); got != want.credited {
		t.Errorf("target credited build-written = %v (reason %q), want %v", got, u.Reason, want.credited)
	}

	for _, c := range []struct {
		name      string
		got, want uint64
	}{
		{"buildWritten", w.BuildWritten, want.buildWritten},
		{"taintedAtOpen", w.TaintedAtOpen, want.taintedAtOpen},
		{"taintedLater", w.TaintedLater, want.taintedLater},
		{"voided", w.Voided, want.voided},
		{"taintOpens", w.TaintOpens, want.taintOpens},
		{"taintReceives", w.TaintReceives, want.taintRecv},
		{"taintTruncates", w.TaintTruncates, want.taintTrunc},
		{"reusedKeys", w.ReusedKeys, 0},
		{"raceTaints", w.RaceTaints, 0},
		{"bornOverflow", w.BornOverflow, 0},
	} {
		if c.name == "taintOpens" && want.genChanged {
			continue
		}
		if c.got != c.want {
			t.Errorf("capture.writers.%s = %d, want %d (%+v)", c.name, c.got, c.want, *w)
		}
	}
	if w.Births < want.minBirths {
		t.Errorf("capture.writers.births = %d, want at least %d", w.Births, want.minBirths)
	}
	floors := []struct {
		name      string
		got, want uint64
	}{{"taintIoctls", w.TaintIoctls, want.taintIoctl}}
	if !want.genChanged {
		floors = append(floors, struct {
			name      string
			got, want uint64
		}{"taintPermissions", w.TaintPermissions, want.taintPerm})
	}
	for _, c := range floors {
		if c.want == 0 && c.got != 0 {
			t.Errorf("capture.writers.%s = %d, want 0 (%+v)", c.name, c.got, *w)
		} else if c.got < c.want {
			t.Errorf("capture.writers.%s = %d, want at least %d (%+v)", c.name, c.got, c.want, *w)
		}
	}
	// The target's own tally: the census counts it where its snapshot says.
	switch u.writer.state {
	case ebpf.WriterStateAbsent:
		if w.Absent == 0 {
			t.Errorf("capture.writers.absent = 0 with an ABSENT target")
		}
	case ebpf.WriterStateUnsupportedFS:
		if w.UnsupportedFS == 0 {
			t.Errorf("capture.writers.unsupportedFs = 0 with an UNSUPPORTED_FS target")
		}
	case ebpf.WriterStateMulti:
		if w.Multi == 0 {
			t.Errorf("capture.writers.multi = 0 with a MULTI target")
		}
	}

	// opens-unhashed: recounted from the final processes, build-written
	// entries out, and the target in it unless credited.
	var total, built uint64
	for _, p := range rc.Processes {
		for _, e := range p.UnhashedOpens {
			switch {
			case strings.HasPrefix(e.Reason, reasonPseudoFS):
			case strings.HasPrefix(e.Reason, reasonBuildWritten):
				built++
			default:
				total++
			}
		}
	}
	d := rc.Summary.Diagnostics
	// Without a child read nothing credited can be promoted (every credited
	// read is its creator's, who opened the path to write), so the counts are
	// equal; with one, the child's entry may have left for OpenedFiles.
	floor := want.buildWritten
	if want.child != nil {
		floor = 0
		if want.credited {
			floor = 1
		}
	}
	if d.UnhashedOpensTotal != total || d.UnhashedOpensBuildWritten != built || built < floor || built > want.buildWritten {
		t.Errorf("diagnostics unhashedOpensTotal=%d unhashedOpensBuildWritten=%d; recount %d and %d, want build-written in [%d, %d]",
			d.UnhashedOpensTotal, d.UnhashedOpensBuildWritten, total, built, floor, want.buildWritten)
	}
	if !want.credited && total == 0 {
		t.Errorf("the uncredited target is not counted in opens-unhashed")
	}
	gaps := map[string]TraceGap{}
	if rc.Summary.Coverage != nil {
		gaps = gapKinds(rc.Summary.Coverage)
	}
	if g, ok := gaps[GapOpensUnhashed]; ok != (total > 0) || g.Count != total {
		t.Errorf("gap %s = %+v (present %v), want count %d", GapOpensUnhashed, g, ok, total)
	}
	if g, ok := gaps[GapWritersUnproven]; ok != (want.voided > 0) || g.Count != want.voided {
		t.Errorf("gap %s = %+v (present %v), want count %d", GapWritersUnproven, g, ok, want.voided)
	}
}

// expectBuildWrittenOrHashed is scenario b's contract: the ledger credited
// buildWritten reads of path before the merge and judged nothing tainted, and
// after the merge every record of path is a digest or a build-written
// unhashed entry, never an uncredited gap.
func expectBuildWrittenOrHashed(t *testing.T, rc *CommandRun, o *wiOutsider, path string, buildWritten uint64) {
	t.Helper()
	w := writersOf(t, rc)
	requireLedgerOn(t, w)
	o.assertNotTraced(t, rc)
	for _, c := range []struct {
		name      string
		got, want uint64
	}{
		{"buildWritten", w.BuildWritten, buildWritten},
		{"taintedAtOpen", w.TaintedAtOpen, 0},
		{"taintedLater", w.TaintedLater, 0},
		{"voided", w.Voided, 0},
		{"taintOpens", w.TaintOpens, 0},
		{"taintReceives", w.TaintReceives, 0},
		{"taintTruncates", w.TaintTruncates, 0},
		{"taintPermissions", w.TaintPermissions, 0},
		{"taintIoctls", w.TaintIoctls, 0},
		{"reusedKeys", w.ReusedKeys, 0},
		{"raceTaints", w.RaceTaints, 0},
		{"bornOverflow", w.BornOverflow, 0},
	} {
		if c.got != c.want {
			t.Errorf("capture.writers.%s = %d, want %d (%+v)", c.name, c.got, c.want, *w)
		}
	}
	if w.Births < 1 {
		t.Errorf("capture.writers.births = %d, want at least 1", w.Births)
	}
	records, built, gaps := 0, uint64(0), 0
	for _, p := range rc.Processes {
		if ds, ok := p.OpenedFiles[path]; ok && len(ds) > 0 {
			records++
		}
		for _, u := range p.UnhashedOpens {
			if u.Path != path {
				continue
			}
			records++
			if strings.HasPrefix(u.Reason, reasonBuildWritten) {
				continue
			}
			gaps++
			t.Errorf("pid %d: uncredited unhashed entry %q (snapshot %s)", p.ProcessID, u.Reason, wiStateName(u.writer.state))
		}
	}
	var allBuilt uint64
	for _, p := range rc.Processes {
		for _, u := range p.UnhashedOpens {
			if strings.HasPrefix(u.Reason, reasonBuildWritten) {
				allBuilt++
				if u.Path == path {
					built++
				}
			}
		}
	}
	d := rc.Summary.Diagnostics
	if d.UnhashedOpensBuildWritten != allBuilt || allBuilt > buildWritten || built != allBuilt {
		t.Errorf("unhashedOpensBuildWritten = %d; recount %d (%d at the path), want equal and at most %d",
			d.UnhashedOpensBuildWritten, allBuilt, built, buildWritten)
	}
	if records == 0 {
		t.Errorf("no process has any record of %s", path)
	}
	if gaps > 0 || records == 0 || t.Failed() {
		t.Logf("%s", wiPathReport(rc, path))
	}
}

// expectWriterHoldsNoDigest asserts that no process that opened path with
// write intent holds a digest for it: fanotify's one digest of the path was
// taken at another process's open, not at the one the writer read through.
func expectWriterHoldsNoDigest(t *testing.T, rc *CommandRun, path string) {
	t.Helper()
	writers := 0
	for _, p := range rc.Processes {
		if !p.wroteOpen(path) {
			continue
		}
		writers++
		if ds, ok := p.OpenedFiles[path]; ok && len(ds) > 0 {
			t.Errorf("pid %d opened %s with write intent yet holds a digest: %v", p.ProcessID, path, ds)
		}
	}
	if writers == 0 {
		t.Errorf("no process opened %s with write intent", path)
	}
	if t.Failed() {
		t.Logf("%s", wiPathReport(rc, path))
	}
}

// expectChildRead checks the child's read of path: promoted to a digest, or
// exactly one unhashed entry with the wanted snapshot and verdict. An
// uncredited entry where credit was due, or a credited one where none was,
// fails.
func expectChildRead(t *testing.T, rc *CommandRun, pid int, path string, want wiChildWant) {
	t.Helper()
	var proc *ProcessInfo
	for i := range rc.Processes {
		if rc.Processes[i].ProcessID == pid {
			proc = &rc.Processes[i]
		}
	}
	if proc == nil {
		t.Fatalf("the build's child (pid %d) is not among the traced processes", pid)
	}
	var entries []UnhashedOpen
	for _, u := range proc.UnhashedOpens {
		if u.Path == path {
			entries = append(entries, u)
		}
	}
	switch len(entries) {
	case 0:
		if want.unhashed {
			t.Errorf("child's write-open read of %s left no unhashed entry\n%s", path, wiPathReport(rc, path))
		} else if ds, ok := proc.OpenedFiles[path]; !ok || len(ds) == 0 {
			t.Errorf("child read of %s is neither hashed nor unhashed (openedFiles entry %v, present %v)\n%s", path, ds, ok, wiPathReport(rc, path))
		}
	case 1:
		u := entries[0]
		if u.writer.state != want.state {
			t.Errorf("child read snapshot = %s, want %s", wiStateName(u.writer.state), wiStateName(want.state))
		}
		if got := strings.HasPrefix(u.Reason, reasonBuildWritten); got != want.credited {
			t.Errorf("child read credited build-written = %v (reason %q), want %v", got, u.Reason, want.credited)
		}
		if ds := proc.OpenedFiles[path]; len(ds) != 0 {
			t.Errorf("child read of %s is both hashed (%v) and unhashed", path, ds)
		}
	default:
		t.Errorf("child has %d unhashed entries for %s, want at most 1: %+v", len(entries), path, entries)
	}
}

// wiPathReport is every process's record of path (pid, comm, parent, its
// OpenedFiles entry with or without a digest, its unhashed entries with their
// snapshots) and fanotify's view of it, for a failure that lost an entry.
func wiPathReport(rc *CommandRun, path string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "records of %s:\n", path)
	for _, p := range rc.Processes {
		ds, opened := p.OpenedFiles[path]
		var un []string
		for _, u := range p.UnhashedOpens {
			if u.Path == path {
				un = append(un, fmt.Sprintf("{%s %q}", wiStateName(u.writer.state), u.Reason))
			}
		}
		if !opened && len(un) == 0 {
			continue
		}
		opf := "absent"
		switch {
		case opened && ds == nil:
			opf = "nil (write-open)"
		case opened:
			opf = fmt.Sprintf("digest %v", ds)
		}
		fmt.Fprintf(&b, "  pid=%d comm=%q parent=%d openedFiles=%s unhashed=%v\n", p.ProcessID, p.Comm, p.ParentPID, opf, un)
	}
	if rc.Summary != nil {
		if h, ok := rc.Summary.FanotifyOnlyDigests[path]; ok {
			fmt.Fprintf(&b, "  fanotifyOnlyDigests[path]=%s\n", h)
		}
		fmt.Fprintf(&b, "  fanotifyOnlyDigests: %d paths %v\n", len(rc.Summary.FanotifyOnlyDigests), wiMapKeys(rc.Summary.FanotifyOnlyDigests, 20))
	}
	return b.String()
}

func wiMapKeys(m map[string]string, n int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys[:min(len(keys), n)]
}

func writersOf(t *testing.T, rc *CommandRun) *WritersDiagnostics {
	t.Helper()
	if rc.Summary == nil || rc.Summary.Diagnostics.Capture == nil || rc.Summary.Diagnostics.Capture.Writers == nil {
		t.Fatalf("the eBPF trace carries no diagnostics.capture.writers")
	}
	return rc.Summary.Diagnostics.Capture.Writers
}

// requireLedgerOn fails unless the ledger ran healthy. A kernel that cannot
// run it (no hook target in BTF, no recursion_misses, no fentry fork hook) is
// a skip; any other reason is a failure.
func requireLedgerOn(t *testing.T, w *WritersDiagnostics) {
	t.Helper()
	if w.Mode == ebpf.WritersModeBornLedger {
		return
	}
	for _, kernel := range []string{"kernel BTF has no function", "the program expects", "recursion_misses not reported", "no fork lineage"} {
		if strings.Contains(w.Reason, kernel) {
			t.Skipf("this kernel cannot run the born ledger: %s (linuxkit kernels, Docker Desktop's among them, lack security_path_truncate)", w.Reason)
		}
	}
	t.Fatalf("born ledger mode = %q: %s", w.Mode, w.Reason)
}

// skipIfNoBornLedgerKernel skips where the kernel's BTF lacks a ledger hook
// target: the hook cannot attach, so the ledger is off by construction.
func skipIfNoBornLedgerKernel(t *testing.T) {
	t.Helper()
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Skipf("kernel BTF unavailable, the born ledger cannot attach: %v", err)
	}
	for _, fn := range []string{"security_file_open", "security_file_receive", "security_path_truncate"} {
		var f *btf.Func
		if err := spec.TypeByName(fn, &f); err != nil {
			t.Skipf("this kernel's BTF has no %s, so the born ledger cannot attach and stays off "+
				"(linuxkit kernels, Docker Desktop's among them, lack security_path_truncate): %v", fn, err)
		}
	}
}

var wiLedgerFS = map[int64]string{
	unix.EXT4_SUPER_MAGIC:  "ext4",
	unix.XFS_SUPER_MAGIC:   "xfs",
	unix.BTRFS_SUPER_MAGIC: "btrfs",
	unix.TMPFS_MAGIC:       "tmpfs",
}

func wiFSType(dir string) (int64, error) {
	var st unix.Statfs_t
	err := unix.Statfs(dir, &st)
	return int64(st.Type), err //nolint:unconvert // Statfs_t.Type width differs across GOARCH
}

// writerScratch is a temp dir on a filesystem the ledger credits: the test's
// own temp dir, or a tmpfs mounted over it.
func writerScratch(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	typ, err := wiFSType(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := wiLedgerFS[typ]; ok {
		return dir
	}
	wiMountTmpfs(t, dir, fmt.Sprintf("the temp dir is on filesystem 0x%x, which the born ledger does not credit", typ))
	return dir
}

func wiMountTmpfs(t *testing.T, dir, why string) {
	t.Helper()
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "size=512m,mode=0755"); err != nil {
		t.Skipf("%s, and mounting a tmpfs there was refused: %v (these tests need a writable tmp on ext4, xfs, btrfs or tmpfs)", why, err)
	}
	t.Cleanup(func() { _ = unix.Unmount(dir, unix.MNT_DETACH) })
}

func wiSubdir(t *testing.T, base, name string) string {
	t.Helper()
	d := filepath.Join(base, name)
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	return d
}

func wiStateName(s uint8) string {
	names := map[uint8]string{
		ebpf.WriterStateNone: "NONE", ebpf.WriterStateAbsent: "ABSENT",
		ebpf.WriterStateCreatedNow: "CREATED_NOW", ebpf.WriterStateCleanAtOpen: "CLEAN_AT_OPEN",
		ebpf.WriterStateTaintedAtOpen: "TAINTED_AT_OPEN", ebpf.WriterStateUnsupportedFS: "UNSUPPORTED_FS",
		ebpf.WriterStateMulti: "MULTI", ebpf.WriterStateNonRegular: "NONREGULAR",
		ebpf.WriterStateLedgerFull: "LEDGER_FULL",
	}
	if n, ok := names[s]; ok {
		return n
	}
	return fmt.Sprintf("state(%d)", s)
}

func wiReadIndices(t *testing.T, path string) []uint64 {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("race log: %v", err)
	}
	fields := strings.Fields(string(b))
	out := make([]uint64, 0, len(fields))
	for _, f := range fields {
		i, err := strconv.ParseUint(f, 10, 64)
		if err != nil {
			t.Fatalf("race log %s: %q: %v", path, f, err)
		}
		out = append(out, i)
	}
	return out
}

// wiOutsider is the running outside writer.
type wiOutsider struct {
	sock string
	pid  int
}

// startOutsider launches the outsider before any trace: a launcher process
// starts it in a new session and exits, so it is reparented away from this
// process and is nobody's descendant in the trace.
func startOutsider(t *testing.T) *wiOutsider {
	t.Helper()
	// The outsider runs as root and writes where it is told: it answers only
	// requests carrying this token, from a peer of its own uid, on a socket
	// whose name is unpredictable. wiCall (here and in the builds, which
	// inherit the environment) reads the token from wiTokenEnv.
	tok := make([]byte, 32)
	if _, err := rand.Read(tok); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(tok)
	t.Setenv(wiTokenEnv, token)
	sock := fmt.Sprintf("@cilock-wi-%s-%d", token[:16], os.Getpid())
	cmd := exec.Command(os.Args[0], wiHelperRun)
	cmd.Env = append(wiCleanEnv(), wiRoleEnv+"=launcher", wiSockEnv+"="+sock, wiTokenEnv+"="+token,
		wiLogEnv+"="+filepath.Join(t.TempDir(), "outsider.log"))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("outsider launcher: %v: %s", err, out)
	}
	var pid int
	for _, line := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, "ready "); ok {
			pid, _ = strconv.Atoi(strings.TrimSpace(rest))
		}
	}
	if pid <= 0 {
		t.Fatalf("outsider launcher printed no pid: %q", out)
	}
	o := &wiOutsider{sock: sock, pid: pid}
	t.Cleanup(func() {
		if _, err := wiCall(sock, "quit", -1); err != nil {
			_ = unix.Kill(pid, unix.SIGKILL)
		}
	})
	reply, err := wiCall(sock, "pid", -1)
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(reply)
	if len(f) != 3 || f[1] != strconv.Itoa(pid) {
		t.Fatalf("outsider pid reply %q, launcher said %d", reply, pid)
	}
	if ppid, _ := strconv.Atoi(f[2]); ppid == os.Getpid() || ppid == pid {
		t.Fatalf("outsider ppid %d: it must not be a child of the tracer (pid %d)", ppid, os.Getpid())
	}
	return o
}

// assertNotTraced fails if the outsider shows up as a traced process: the
// scenario's premise (a writer with no lineage) would not hold.
func (o *wiOutsider) assertNotTraced(t *testing.T, rc *CommandRun) {
	t.Helper()
	for _, p := range rc.Processes {
		if p.ProcessID == o.pid {
			t.Fatalf("the outsider (pid %d) was traced as part of the build", o.pid)
		}
	}
}

// runBuild traces this test binary in the build role for scenario.
func (o *wiOutsider) runBuild(t *testing.T, scenario, dir, arg string) *CommandRun {
	t.Helper()
	t.Setenv(wiRoleEnv, "build")
	t.Setenv(wiScenarioEnv, scenario)
	t.Setenv(wiDirEnv, dir)
	t.Setenv(wiSockEnv, o.sock)
	t.Setenv(wiArgEnv, arg)
	rc := wiRunTraced(t, []string{os.Args[0], wiHelperRun})
	switch rc.ExitCode {
	case 0:
	case wiSkipCode:
		t.Skipf("build skipped: %s", strings.TrimSpace(rc.Stderr))
	default:
		t.Fatalf("traced build %s exited %d: %s", scenario, rc.ExitCode, rc.Stderr)
	}
	return rc
}

// wiRunTraced is runUnderEBPFRun (the same context: no cache patterns, every
// fixture under the temp dir is a material) that also sees Attest's error, so
// fanotify that cannot arm is a skip, and any other error is a failure.
func wiRunTraced(t *testing.T, argv []string) *CommandRun {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	actx, err := attestation.NewContext("writer-identity",
		[]attestation.Attestor{},
		attestation.WithContext(ctx),
		attestation.WithWorkingDir(t.TempDir()),
		attestation.WithHashes(defaultHashes()),
		attestation.WithCachePatternOptions(attestation.CachePatternOptions{
			DisableDefaults:    true,
			DisableSystemQuery: true,
		}),
	)
	if err != nil {
		t.Fatalf("ctx: %v", err)
	}
	rc := New(WithCommand(argv), WithTracing(true), WithSilent(true))
	if err := rc.Attest(actx); err != nil {
		var fanErr *fanotifyUnavailableError
		if errors.As(err, &fanErr) {
			t.Skipf("these tests take the fanotify-on path and fanotify cannot arm here: %v", err)
		}
		if rc.ExitCode == 0 {
			t.Fatalf("traced build: %v", err)
		}
		t.Logf("Attest: %v", err)
	}
	return rc
}

func wiCleanEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "CILOCK_WI_") {
			out = append(out, kv)
		}
	}
	return out
}

func wiSetEnv(env []string, k, v string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, k+"=") {
			out = append(out, kv)
		}
	}
	return append(out, k+"="+v)
}

// wiCall sends one command to the outsider (with fd as SCM_RIGHTS when fd is
// not -1), prefixed by the token in wiTokenEnv, and returns its reply, an
// error unless it begins with "ok".
func wiCall(sock, cmd string, fd int) (string, error) {
	token := os.Getenv(wiTokenEnv)
	if token == "" {
		return "", fmt.Errorf("outsider %q: %s is not set", cmd, wiTokenEnv)
	}
	c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: sock, Net: "unixpacket"})
	if err != nil {
		return "", fmt.Errorf("dial outsider: %w", err)
	}
	defer func() { _ = c.Close() }()
	var oob []byte
	if fd >= 0 {
		oob = unix.UnixRights(fd)
	}
	if _, _, err := c.WriteMsgUnix([]byte(token+" "+cmd), oob, nil); err != nil {
		return "", fmt.Errorf("outsider %q: %w", cmd, err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Minute))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return "", fmt.Errorf("outsider %q: %w", cmd, err)
	}
	reply := string(buf[:n])
	if !strings.HasPrefix(reply, "ok") {
		return reply, fmt.Errorf("outsider %q: %s", cmd, reply)
	}
	return reply, nil
}

// wiSkip is a precondition a helper could not meet (exit wiSkipCode).
type wiSkip string

func (s wiSkip) Error() string { return string(s) }

// TestWriterIdentityHelperProcess is the re-executed test binary in one of
// TestWriterIdentity's helper roles; without a role it does nothing.
func TestWriterIdentityHelperProcess(t *testing.T) {
	role := os.Getenv(wiRoleEnv)
	if role == "" {
		t.Skip("helper process for TestWriterIdentity")
	}
	dir, arg := os.Getenv(wiDirEnv), os.Getenv(wiArgEnv)
	var err error
	switch role {
	case "launcher":
		err = wiLaunch()
	case "outsider":
		err = wiServeOutsider()
	case "build":
		err = wiBuild(os.Getenv(wiScenarioEnv), dir, os.Getenv(wiSockEnv), arg)
	case "child-read":
		// arg is "rdonly:" or "rdwr:" and the prefix the child must read back.
		mode, want, _ := strings.Cut(arg, ":")
		flags := unix.O_RDONLY
		if mode == "rdwr" {
			flags = unix.O_RDWR
		}
		err = os.WriteFile(filepath.Join(dir, wiChildPid), []byte(strconv.Itoa(os.Getpid())), 0o644)
		if err == nil {
			err = wiReopenRead(filepath.Join(dir, wiTarget), flags, []byte(want))
		}
	case "race-chunk":
		err = wiRaceChunkRun(dir, arg)
	case "overlay":
		err = wiOverlayBuild(dir)
	default:
		err = fmt.Errorf("unknown role %q", role)
	}
	var skip wiSkip
	if errors.As(err, &skip) {
		fmt.Fprintln(os.Stderr, skip.Error())
		os.Exit(wiSkipCode)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "writer-identity %s: %v\n", role, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// wiLaunch starts the outsider in a new session, waits until it listens,
// prints its pid and returns without waiting for it: the outsider outlives
// this process and is reparented.
func wiLaunch() error {
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	logf, err := os.OpenFile(os.Getenv(wiLogEnv), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	cmd := exec.Command(os.Args[0], wiHelperRun)
	cmd.Env = wiSetEnv(os.Environ(), wiRoleEnv, "outsider")
	cmd.ExtraFiles = []*os.File{w}
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = w.Close()
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil {
		return fmt.Errorf("outsider never became ready: %w", err)
	}
	fmt.Print(line)
	return nil
}

type wiOutsiderState struct {
	token string
	mu    sync.Mutex
	held  []int
	spin  *wiSpinner
}

func wiServeOutsider() error {
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: os.Getenv(wiSockEnv), Net: "unixpacket"})
	if err != nil {
		return err
	}
	token := os.Getenv(wiTokenEnv)
	if len(token) != 64 {
		return fmt.Errorf("%s must be the launcher's 32-byte hex token", wiTokenEnv)
	}
	ready := os.NewFile(3, "ready")
	fmt.Fprintf(ready, "ready %d\n", os.Getpid())
	_ = ready.Close()
	s := &wiOutsiderState{token: token}
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			return err
		}
		if !wiPeerIsOwnUID(c) {
			_ = c.Close()
			continue
		}
		go s.serve(c)
	}
}

// wiPeerIsOwnUID reports whether the connected peer (SO_PEERCRED) runs as
// this process's effective uid; an unreadable credential is a refusal.
func wiPeerIsOwnUID(c *net.UnixConn) bool {
	rc, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var cred *unix.Ucred
	var credErr error
	if err := rc.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || credErr != nil || cred == nil {
		return false
	}
	return int(cred.Uid) == os.Geteuid()
}

func (s *wiOutsiderState) serve(c *net.UnixConn) {
	defer func() { _ = c.Close() }()
	buf := make([]byte, 64<<10)
	oob := make([]byte, unix.CmsgSpace(4*4))
	for {
		n, oobn, _, _, err := c.ReadMsgUnix(buf, oob)
		if err != nil || n == 0 {
			return
		}
		f := strings.Fields(string(buf[:n]))
		if len(f) == 0 || subtle.ConstantTimeCompare([]byte(f[0]), []byte(s.token)) != 1 {
			wiCloseRights(oob[:oobn])
			if _, err := c.Write([]byte("denied")); err != nil {
				return
			}
			continue
		}
		reply := s.do(f[1:], oob[:oobn])
		if _, err := c.Write([]byte(reply)); err != nil {
			return
		}
		if reply == "ok bye" {
			os.Exit(0)
		}
	}
}

// wiCloseRights closes any descriptors a refused request carried.
func wiCloseRights(oob []byte) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return
	}
	for i := range msgs {
		fds, _ := unix.ParseUnixRights(&msgs[i])
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}
}

// wiWriteTo opens path for write (never creating it) and writes data.
func wiWriteTo(path, data string) error {
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	_, err = unix.Write(fd, []byte(data))
	return err
}

// do runs one outsider command. Every file operation here is an outside
// write: this process has no lineage.
func (s *wiOutsiderState) do(f []string, oob []byte) string {
	if len(f) == 0 {
		return "err empty command"
	}
	argc := map[string]int{"pid": 0, "quit": 0, "create": 2, "openw": 2, "hold": 1, "recvfd": 1,
		"truncate": 2, "rename": 2, "link": 3, "spin": 2, "stopspin": 1, "uring": 3, "uringpid": 5, "setver": 2, "stealwrite": 3, "exchange": 2}
	if n, ok := argc[f[0]]; !ok || len(f)-1 != n {
		return fmt.Sprintf("err bad command %q", strings.Join(f, " "))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	switch f[0] {
	case "pid":
		return fmt.Sprintf("ok %d %d", os.Getpid(), os.Getppid())
	case "quit":
		return "ok bye"
	case "create":
		err = os.WriteFile(f[1], []byte(f[2]+"\n"), 0o644)
	case "openw":
		err = wiWriteTo(f[1], f[2])
	case "hold":
		var fd int
		if fd, err = unix.Open(f[1], unix.O_RDWR|unix.O_CLOEXEC, 0); err == nil {
			s.held = append(s.held, fd) // never closed: held past the trace
		}
	case "recvfd":
		var msgs []unix.SocketControlMessage
		var fds []int
		if msgs, err = unix.ParseSocketControlMessage(oob); err == nil && len(msgs) == 1 {
			fds, err = unix.ParseUnixRights(&msgs[0])
		}
		if err == nil && len(fds) != 1 {
			err = fmt.Errorf("want one descriptor, got %d (%d messages)", len(fds), len(msgs))
		}
		if err == nil {
			_, err = unix.Write(fds[0], []byte(f[1]))
		}
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	case "truncate":
		var size int64
		if size, err = strconv.ParseInt(f[2], 10, 64); err == nil {
			err = unix.Truncate(f[1], size)
		}
	case "rename":
		err = unix.Rename(f[1], f[2])
	case "link":
		if err = unix.Link(f[1], f[2]); err == nil {
			err = wiWriteTo(f[2], f[3])
		}
	case "uring", "uringpid":
		err = wiOutsiderUring(f, oob)
	case "stealwrite":
		// pidfd_getfd of the build's own regular-file descriptor, then a
		// write through the stolen descriptor: no open, no SCM_RIGHTS.
		var fd int
		if fd, err = wiPidfdGetfd(f[1], f[2]); err == nil {
			_, err = unix.Write(fd, []byte(f[3]))
			_ = unix.Close(fd)
		}
	case "exchange":
		err = unix.Renameat2(unix.AT_FDCWD, f[1], unix.AT_FDCWD, f[2], unix.RENAME_EXCHANGE)
	case "setver":
		var changed bool
		if changed, err = wiSetVersionWrite(f[1], f[2]); err == nil && changed {
			return "ok changed"
		} else if err == nil {
			return "ok unchanged"
		}
	case "spin":
		if s.spin != nil {
			return "err already spinning"
		}
		s.spin, err = wiStartSpinner(f[1], f[2])
	case "stopspin":
		if s.spin == nil {
			return "err not spinning"
		}
		var n int
		n, err = s.spin.stopAndLog(f[1])
		s.spin = nil
		if err == nil {
			return fmt.Sprintf("ok %d", n)
		}
	}
	if err != nil {
		return "err " + err.Error()
	}
	return "ok"
}

// wiSpinner is scenario j's outside writer: it reads the iteration the build
// announces in a shared mapping and keeps trying to write the current and
// the next iteration's file, so it opens names the moment they appear.
type wiSpinner struct {
	stop   atomic.Bool
	wg     sync.WaitGroup
	mem    []byte
	landed []map[uint64]bool
}

func wiMapSeq(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	return unix.Mmap(fd, 0, 16, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
}

func wiSeqWord(mem []byte) *uint64 { return (*uint64)(unsafe.Pointer(&mem[0])) }

func wiStartSpinner(dir, seq string) (*wiSpinner, error) {
	mem, err := wiMapSeq(seq)
	if err != nil {
		return nil, err
	}
	landed := map[uint64]bool{}
	s := &wiSpinner{mem: mem, landed: []map[uint64]bool{landed}}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		// The last CPU; the build races from the first (wiPinToCPU).
		wiPinToCPU(runtime.NumCPU() - 1)
		defer runtime.UnlockOSThread()
		cur := wiSeqWord(mem)
		for !s.stop.Load() {
			c := atomic.LoadUint64(cur) // the build is on iteration c-1
			if c == 0 {
				runtime.Gosched()
				continue
			}
			for _, i := range [2]uint64{c - 1, c} {
				fd, err := unix.Open(dir+"/r"+strconv.FormatUint(i, 10), unix.O_WRONLY|unix.O_CLOEXEC, 0)
				if err != nil {
					continue
				}
				if n, _ := unix.Write(fd, []byte("O"+strconv.FormatUint(i, 10)+"\n")); n > 0 {
					landed[i] = true
				}
				_ = unix.Close(fd)
			}
		}
	}()
	return s, nil
}

func (s *wiSpinner) stopAndLog(out string) (int, error) {
	s.stop.Store(true)
	s.wg.Wait()
	_ = unix.Munmap(s.mem)
	all := map[uint64]bool{}
	for _, m := range s.landed {
		for i := range m {
			all[i] = true
		}
	}
	return len(all), wiWriteIndices(out, all)
}

func wiWriteIndices(path string, set map[uint64]bool) error {
	idx := make([]uint64, 0, len(set))
	for i := range set {
		idx = append(idx, i)
	}
	sort.Slice(idx, func(a, b int) bool { return idx[a] < idx[b] })
	var b strings.Builder
	for _, i := range idx {
		b.WriteString(strconv.FormatUint(i, 10))
		b.WriteByte('\n')
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

// --- the traced build ---

func wiContent(tag string) []byte {
	line := []byte(tag + "-build-bytes\n")
	return bytes.Repeat(line, wiContentSize/len(line)+1)[:wiContentSize]
}

func wiExpect(sock, cmd string) error {
	_, err := wiCall(sock, cmd, -1)
	return err
}

// wiBuild is the traced build's side of each scenario.
func wiBuild(scn, dir, sock, arg string) error {
	p := filepath.Join(dir, wiTarget)
	body := wiContent("B-" + scn)
	head := body[:32]
	switch scn {
	case "a", "l", "m":
		return wiCreateReadBack(p, body, nil, head)
	case "b":
		if err := wiCreateReadBack(p, body, nil, head); err != nil {
			return err
		}
		return wiSpawn("child-read", dir, "rdonly:B-b-build-bytes", nil)
	case "tmp-rename":
		tmp := p + ".tmp"
		if err := wiCreateReadBack(tmp, body, func(int) error {
			return wiExpect(sock, "openw "+tmp+" OUTSIDER-tmp-rename")
		}, []byte("OUTSIDER-tmp-rename")); err != nil {
			return err
		}
		if err := os.Rename(tmp, p); err != nil {
			return err
		}
		return wiSpawn("child-read", dir, "rdwr:OUTSIDER-tmp-rename", nil)
	case "c-later":
		return wiCreateReadBack(p, body, func(int) error {
			return wiExpect(sock, "openw "+p+" OUTSIDER-c-later")
		}, []byte("OUTSIDER-c-later"))
	case "c-before":
		if err := wiWriteNew(p, body); err != nil {
			return err
		}
		if err := wiExpect(sock, "openw "+p+" OUTSIDER-c-before"); err != nil {
			return err
		}
		return wiReopenRead(p, unix.O_RDWR, []byte("OUTSIDER-c-before"))
	case "d":
		fd, err := wiCreateReadBackFD(p, body, nil, head)
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(fd) }()
		return wiExpect(sock, "hold "+p)
	case "e":
		return wiCreateReadBack(p, body, func(fd int) error {
			_, err := wiCall(sock, "recvfd OUTSIDER-e", fd)
			return err
		}, []byte("OUTSIDER-e"))
	case "f":
		return wiCreateReadBack(p, body, func(int) error {
			return wiExpect(sock, "truncate "+p+" 4096")
		}, head)
	case "g":
		if err := wiCreateReadBack(p, body, nil, head); err != nil {
			return err
		}
		if err := wiExpect(sock, "rename "+filepath.Join(dir, "q.bin")+" "+p); err != nil {
			return err
		}
		return wiSpawn("child-read", dir, "rdwr:OUTSIDER-g", nil)
	case "h":
		return wiCreateReadBack(p, body, func(int) error {
			return wiExpect(sock, "link "+p+" "+filepath.Join(dir, "t2.bin")+" OUTSIDER-h")
		}, []byte("OUTSIDER-h"))
	case "i":
		// O_RDWR|O_TRUNC of the pre-trace file, then a read back through it.
		fd, err := unix.Open(p, unix.O_RDWR|unix.O_TRUNC|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(fd) }()
		if err := wiPwriteAll(fd, body); err != nil {
			return err
		}
		got, err := wiPread(fd, len(body))
		if err != nil {
			return err
		}
		if !bytes.Equal(got, body) {
			return fmt.Errorf("read back %q, want the bytes just written", got)
		}
		return nil
	case "j":
		return wiRaceBuild(dir, sock, arg)
	case "o":
		return wiCreateReadBack(p, body, func(int) error {
			reply, err := wiCall(sock, "setver "+p+" OUTSIDER-o", -1)
			if err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(dir, wiSetverResult), []byte(strings.TrimPrefix(reply, "ok ")), 0o644)
		}, []byte("OUTSIDER-o"))
	case "p":
		return wiCreateReadBack(p, body, func(fd int) error {
			reply, err := wiCall(sock, fmt.Sprintf("stealwrite %d %d OUTSIDER-p", os.Getpid(), fd), -1)
			if err != nil && (strings.Contains(err.Error(), "not implemented") || strings.Contains(err.Error(), "not permitted")) {
				return wiSkip("pidfd_getfd of the build's descriptor was refused: " + err.Error() + " " + reply)
			}
			return err
		}, []byte("OUTSIDER-p"))
	case "q":
		// An outside file hard-linked into the build's tree under a name the
		// build then reads: it was never born to the build.
		if err := unix.Link(filepath.Join(dir, "outside.bin"), p); err != nil {
			return err
		}
		return wiReopenRead(p, unix.O_RDWR, []byte("OUTSIDER-q"))
	case "r":
		// The outsider writes the born file through a bind mount of its
		// directory (arg): one inode under two paths.
		return wiCreateReadBack(p, body, func(int) error {
			return wiExpect(sock, "openw "+filepath.Join(arg, wiTarget)+" OUTSIDER-r")
		}, []byte("OUTSIDER-r"))
	case "s":
		if err := wiCreateReadBack(p, body, nil, head); err != nil {
			return err
		}
		if err := wiExpect(sock, "exchange "+filepath.Join(dir, "q.bin")+" "+p); err != nil {
			return err
		}
		return wiSpawn("child-read", dir, "rdwr:OUTSIDER-s", nil)
	case "n", "n2":
		return wiCreateReadBack(p, body, func(fd int) error {
			return wiUringHandOff(sock, fd, scn)
		}, wiContent("OUTSIDER-"+scn))
	case "k":
		err := wiSpawn("overlay", dir, "", func(c *exec.Cmd) {
			c.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
		})
		var ee *exec.ExitError
		if err != nil && !errors.As(err, &ee) && !errors.As(err, new(wiSkip)) {
			return wiSkip(fmt.Sprintf("unshare(CLONE_NEWNS) for the overlay mount was refused: %v", err))
		}
		return err
	}
	return fmt.Errorf("unknown scenario %q", scn)
}

// wiSpawn runs this binary in role as a child of the build (lineage).
func wiSpawn(role, dir, arg string, mod func(*exec.Cmd)) error {
	cmd := exec.Command(os.Args[0], wiHelperRun)
	env := wiSetEnv(os.Environ(), wiRoleEnv, role)
	env = wiSetEnv(env, wiDirEnv, dir)
	cmd.Env = wiSetEnv(env, wiArgEnv, arg)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if mod != nil {
		mod(cmd)
	}
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == wiSkipCode {
		return wiSkip(role + " child skipped (its reason is above)")
	}
	return err
}

// wiOverlayBuild runs in a private mount namespace: it mounts an overlay
// over dir/{lower,upper,work} and does scenario a in it.
func wiOverlayBuild(dir string) error {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return wiSkip(fmt.Sprintf("making / private in the new mount namespace was refused: %v", err))
	}
	merged := filepath.Join(dir, "merged")
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s",
		filepath.Join(dir, "lower"), filepath.Join(dir, "upper"), filepath.Join(dir, "work"))
	if err := unix.Mount("overlay", merged, "overlay", 0, opts); err != nil {
		return wiSkip(fmt.Sprintf("mount -t overlay was refused: %v", err))
	}
	if typ, err := wiFSType(merged); err != nil || typ != unix.OVERLAYFS_SUPER_MAGIC {
		return fmt.Errorf("merged dir is not an overlay (type 0x%x, %v)", typ, err)
	}
	body := wiContent("B-k")
	return wiCreateReadBack(filepath.Join(merged, wiTarget), body, nil, body[:32])
}

func wiPwriteAll(fd int, b []byte) error {
	for off := 0; off < len(b); {
		n, err := unix.Pwrite(fd, b[off:], int64(off))
		if err != nil {
			return err
		}
		off += n
	}
	return nil
}

func wiPread(fd, n int) ([]byte, error) {
	buf := make([]byte, n)
	got := 0
	for got < n {
		k, err := unix.Pread(fd, buf[got:], int64(got))
		if err != nil {
			return nil, err
		}
		if k == 0 {
			break
		}
		got += k
	}
	return buf[:got], nil
}

// wiWriteNew creates p (it must not exist) write-only and writes body. A
// write-only open is never hashed, so it leaves no unhashed open.
func wiWriteNew(p string, body []byte) error {
	fd, err := unix.Open(p, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0o644)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	return wiPwriteAll(fd, body)
}

// wiCreateReadBack creates p O_RDWR (no O_EXCL: O_CREAT|O_EXCL is never
// hashed), writes body, runs mid with the descriptor and reads back: the
// bytes must begin with want.
func wiCreateReadBack(p string, body []byte, mid func(fd int) error, want []byte) error {
	fd, err := wiCreateReadBackFD(p, body, mid, want)
	if err == nil {
		_ = unix.Close(fd)
	}
	return err
}

// wiCreateReadBackFD is wiCreateReadBack returning the still-open descriptor.
func wiCreateReadBackFD(p string, body []byte, mid func(fd int) error, want []byte) (int, error) {
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		return -1, fmt.Errorf("%s must not exist before the build creates it (%v)", p, err)
	}
	fd, err := unix.Open(p, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC, 0o644)
	if err != nil {
		return -1, err
	}
	fail := func(err error) (int, error) {
		_ = unix.Close(fd)
		return -1, err
	}
	if err := wiPwriteAll(fd, body); err != nil {
		return fail(err)
	}
	if mid != nil {
		if err := mid(fd); err != nil {
			return fail(err)
		}
	}
	got, err := wiPread(fd, len(body))
	if err != nil {
		return fail(err)
	}
	if !bytes.HasPrefix(got, want) {
		return fail(fmt.Errorf("read back %q, want it to begin %q", got[:min(len(got), 64)], want))
	}
	return fd, nil
}

// wiReopenRead opens the existing p with flags (O_RDONLY or O_RDWR) and
// reads it: the bytes must begin with want.
func wiReopenRead(p string, flags int, want []byte) error {
	fd, err := unix.Open(p, flags|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	got, err := wiPread(fd, 4096)
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(got, want) {
		return fmt.Errorf("read %q, want it to begin %q", got[:min(len(got), 64)], want)
	}
	return nil
}

// wiRaceBuild is scenario j's build: it starts the outsider's spinner, runs
// the iterations [lo,hi) in chunk processes, and stops the spinner, which
// logs the iterations its writes landed on.
func wiRaceBuild(dir, sock, arg string) error {
	calm := strings.HasSuffix(arg, ":calm")
	arg = strings.TrimSuffix(arg, ":calm")
	var lo, hi int
	if _, err := fmt.Sscanf(arg, "%d:%d", &lo, &hi); err != nil || lo >= hi {
		return fmt.Errorf("race range %q: %v", arg, err)
	}
	if calm {
		// The control: the outsider stays idle.
		var runErr error
		for c := lo; c < hi && runErr == nil; c += wiRaceChunk {
			runErr = wiSpawn("race-chunk", dir, fmt.Sprintf("%d:%d", c, min(c+wiRaceChunk, hi)), nil)
		}
		return runErr
	}
	if err := wiExpect(sock, "spin "+dir+" "+filepath.Join(dir, "seq")); err != nil {
		return err
	}
	var runErr error
	for c := lo; c < hi && runErr == nil; c += wiRaceChunk {
		runErr = wiSpawn("race-chunk", dir, fmt.Sprintf("%d:%d", c, min(c+wiRaceChunk, hi)), nil)
	}
	if err := wiExpect(sock, "stopspin "+filepath.Join(dir, fmt.Sprintf("landed-%d.txt", lo))); err != nil && runErr == nil {
		runErr = err
	}
	return runErr
}

// wiRaceChunkRun does iterations [lo,hi): announce, create a fresh name
// O_RDWR, write its tag, read it back, close, unlink. A read-back that is not
// exactly the tag is logged as a landing the build saw.
func wiRaceChunkRun(dir, arg string) error {
	var lo, hi uint64
	if _, err := fmt.Sscanf(arg, "%d:%d", &lo, &hi); err != nil || lo >= hi {
		return fmt.Errorf("race chunk %q: %v", arg, err)
	}
	mem, err := wiMapSeq(filepath.Join(dir, "seq"))
	if err != nil {
		return err
	}
	cur := wiSeqWord(mem)
	seen := map[uint64]bool{}
	buf := make([]byte, 64)
	wiPinToCPU(0)
	defer runtime.UnlockOSThread()
	for i := lo; i < hi; i++ {
		atomic.StoreUint64(cur, i+1)
		p := dir + "/r" + strconv.FormatUint(i, 10)
		tag := []byte("B" + strconv.FormatUint(i, 10) + "\n")
		fd, err := unix.Open(p, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC, 0o644)
		if err != nil {
			return err
		}
		if _, err := unix.Pwrite(fd, tag, 0); err != nil {
			_ = unix.Close(fd)
			return err
		}
		n, err := unix.Pread(fd, buf, 0)
		if err != nil || !bytes.Equal(buf[:n], tag) {
			seen[i] = true
		}
		_ = unix.Close(fd)
		if err := unix.Unlink(p); err != nil {
			return err
		}
	}
	return wiWriteIndices(filepath.Join(dir, fmt.Sprintf("obs-%d.txt", lo)), seen)
}

// --- scenario n: an io_uring fixed-file write by the outsider ---
//
// golang.org/x/sys/unix carries the io_uring syscall numbers but none of its
// constants or structs, so they are spelled out here (include/uapi/linux/io_uring.h).

const (
	wiUringOpWrite        = 23 // IORING_OP_WRITE
	wiUringSqeFixedFile   = 1  // IOSQE_FIXED_FILE
	wiUringSetupSQPoll    = 2  // IORING_SETUP_SQPOLL
	wiUringRegisterFiles  = 2  // IORING_REGISTER_FILES
	wiUringEnterGetEvents = 1  // IORING_ENTER_GETEVENTS
	wiUringEnterSQWakeup  = 2  // IORING_ENTER_SQ_WAKEUP
	wiUringOffSqRing      = 0
	wiUringOffCqRing      = 0x8000000
	wiUringOffSqes        = 0x10000000
	wiUringEntries        = 8
	// wiUringPayloadSlot: SQE slots 4..7 (256 bytes) of the shared SQE array
	// carry the outsider's payload, so the SQPOLL thread, which reads user
	// memory in the build's address space, finds it at the build's mapping.
	wiUringPayloadSlot = 4
)

// wiUringParams is struct io_uring_params (120 bytes) with its
// io_sqring_offsets and io_cqring_offsets.
type wiUringParams struct {
	SqEntries, CqEntries, Flags, SqThreadCPU, SqThreadIdle, Features, WqFd uint32
	Resv                                                                   [3]uint32
	SqOff                                                                  struct {
		Head, Tail, RingMask, RingEntries, Flags, Dropped, Array, Resv1 uint32
		UserAddr                                                        uint64
	}
	CqOff struct {
		Head, Tail, RingMask, RingEntries, Overflow, Cqes, Flags, Resv1 uint32
		UserAddr                                                        uint64
	}
}

var _ [120]byte = [unsafe.Sizeof(wiUringParams{})]byte{}

func wiUringParamBytes(p *wiUringParams) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(p)), unsafe.Sizeof(*p))
}

// wiUringHandOff is the build's side of n and n2: it sets up a ring (n2 with
// SQPOLL), registers fd (its O_RDWR descriptor of t.bin) as fixed file 0,
// maps the SQE array and hands the outsider the ring, never t.bin. SCM_RIGHTS
// first; a kernel that refuses io_uring fds over sockets (EINVAL, 6.7 on)
// gets the same ring by pidfd_getfd instead.
func wiUringHandOff(sock string, fd int, scn string) error {
	p := wiUringParams{SqThreadIdle: 2000}
	if scn == "n2" {
		p.Flags = wiUringSetupSQPoll
	}
	r, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, wiUringEntries, uintptr(unsafe.Pointer(&p)), 0)
	if errno != 0 {
		if scn == "n2" || errno == unix.ENOSYS || errno == unix.EPERM {
			return wiSkip(fmt.Sprintf("io_uring_setup(flags 0x%x) failed: %v (seccomp, kernel.io_uring_disabled, or no SQPOLL here)", p.Flags, errno))
		}
		return fmt.Errorf("io_uring_setup: %w", errno)
	}
	ring := int(r)
	defer func() { _ = unix.Close(ring) }()
	if p.SqEntries < wiUringEntries {
		return fmt.Errorf("io_uring_setup gave %d SQ entries, want at least %d", p.SqEntries, wiUringEntries)
	}
	files := []int32{int32(fd)}
	if _, _, errno := unix.Syscall6(unix.SYS_IO_URING_REGISTER, uintptr(ring), wiUringRegisterFiles,
		uintptr(unsafe.Pointer(&files[0])), 1, 0, 0); errno != 0 {
		return fmt.Errorf("IORING_REGISTER_FILES: %w", errno)
	}
	sqes, err := unix.Mmap(ring, wiUringOffSqes, int(p.SqEntries)*64, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
	if err != nil {
		return fmt.Errorf("mmap SQEs: %w", err)
	}
	defer func() { _ = unix.Munmap(sqes) }()
	args := fmt.Sprintf("%s %d OUTSIDER-%s", hex.EncodeToString(wiUringParamBytes(&p)), uintptr(unsafe.Pointer(&sqes[0])), scn)
	_, err = wiCall(sock, "uring "+args, ring)
	if errors.Is(err, unix.EINVAL) {
		_, err = wiCall(sock, fmt.Sprintf("uringpid %s %d %d", args, os.Getpid(), ring), -1)
	}
	return err
}

// wiOutsiderUring is the outsider's side: "uring <params> <build SQEs> <tag>"
// with the ring as SCM_RIGHTS, or "uringpid ... <pid> <fd>" to take it by
// pidfd_getfd. It writes wiContent(tag) to fixed file 0 at offset 0.
func wiOutsiderUring(f []string, oob []byte) error {
	var p wiUringParams
	raw, err := hex.DecodeString(f[1])
	if err != nil || len(raw) != len(wiUringParamBytes(&p)) {
		return fmt.Errorf("bad io_uring params %q (%v)", f[1], err)
	}
	copy(wiUringParamBytes(&p), raw)
	buildSqes, err := strconv.ParseUint(f[2], 10, 64)
	if err != nil {
		return err
	}
	var ring int
	if f[0] == "uring" {
		ring, err = wiOneRight(oob)
	} else {
		ring, err = wiPidfdGetfd(f[4], f[5])
	}
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(ring) }()
	return wiUringSubmitWrite(ring, &p, buildSqes, wiContent(f[3]))
}

func wiOneRight(oob []byte) (int, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return -1, err
	}
	var fds []int
	for i := range msgs {
		got, err := unix.ParseUnixRights(&msgs[i])
		if err != nil {
			return -1, err
		}
		fds = append(fds, got...)
	}
	if len(fds) != 1 {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		return -1, fmt.Errorf("want one descriptor, got %d", len(fds))
	}
	return fds[0], nil
}

func wiPidfdGetfd(pidS, fdS string) (int, error) {
	pid, err := strconv.Atoi(pidS)
	if err != nil {
		return -1, err
	}
	fd, err := strconv.Atoi(fdS)
	if err != nil {
		return -1, err
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return -1, fmt.Errorf("pidfd_open(%d): %w", pid, err)
	}
	defer func() { _ = unix.Close(pidfd) }()
	ring, err := unix.PidfdGetfd(pidfd, fd, 0)
	if err != nil {
		return -1, fmt.Errorf("pidfd_getfd(%d, %d): %w", pid, fd, err)
	}
	return ring, nil
}

// wiUringSubmitWrite maps the ring, submits one IORING_OP_WRITE of payload
// with IOSQE_FIXED_FILE (index 0) at offset 0, waits for its completion and
// requires res == len(payload).
func wiUringSubmitWrite(ring int, p *wiUringParams, buildSqes uint64, payload []byte) error {
	slot := wiUringPayloadSlot * 64
	if p.SqEntries < wiUringEntries || len(payload) != int(wiUringEntries-wiUringPayloadSlot)*64 {
		return fmt.Errorf("ring has %d SQ entries for a %d-byte payload", p.SqEntries, len(payload))
	}
	var maps [][]byte
	defer func() {
		for _, m := range maps {
			_ = unix.Munmap(m)
		}
	}()
	mm := func(off int64, n uint32) ([]byte, error) {
		m, err := unix.Mmap(ring, off, int(n), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
		if err == nil {
			maps = append(maps, m)
		}
		return m, err
	}
	sq, err := mm(wiUringOffSqRing, p.SqOff.Array+p.SqEntries*4)
	if err != nil {
		return fmt.Errorf("mmap SQ ring: %w", err)
	}
	cq, err := mm(wiUringOffCqRing, p.CqOff.Cqes+p.CqEntries*16)
	if err != nil {
		return fmt.Errorf("mmap CQ ring: %w", err)
	}
	sqes, err := mm(wiUringOffSqes, p.SqEntries*64)
	if err != nil {
		return fmt.Errorf("mmap SQEs: %w", err)
	}
	u32 := func(b []byte, off uint32) *uint32 { return (*uint32)(unsafe.Pointer(&b[off])) }

	copy(sqes[slot:], payload)
	addr := uint64(uintptr(unsafe.Pointer(&sqes[slot])))
	sqpoll := p.Flags&wiUringSetupSQPoll != 0
	if sqpoll {
		addr = buildSqes + uint64(slot) // the SQPOLL thread reads the build's address space
	}
	tail := atomic.LoadUint32(u32(sq, p.SqOff.Tail))
	idx := tail & *u32(sq, p.SqOff.RingMask)
	if idx >= wiUringPayloadSlot {
		return fmt.Errorf("SQ slot %d overlaps the payload", idx)
	}
	e := sqes[idx*64 : idx*64+64]
	clear(e)
	e[0], e[1] = wiUringOpWrite, wiUringSqeFixedFile // fd 0 is fixed file 0; off 0
	binary.NativeEndian.PutUint64(e[16:], addr)
	binary.NativeEndian.PutUint32(e[24:], uint32(len(payload)))
	binary.NativeEndian.PutUint64(e[32:], 0x6e) // user_data
	*u32(sq, p.SqOff.Array+idx*4) = idx
	atomic.StoreUint32(u32(sq, p.SqOff.Tail), tail+1)

	flags := uintptr(wiUringEnterGetEvents)
	if sqpoll {
		flags |= wiUringEnterSQWakeup
	}
	head := atomic.LoadUint32(u32(cq, p.CqOff.Head))
	enter := func(toSubmit uintptr) unix.Errno {
		_, _, errno := unix.Syscall6(unix.SYS_IO_URING_ENTER, uintptr(ring), toSubmit, 1, flags, 0, 0)
		return errno
	}
	completed := func() bool { return head != atomic.LoadUint32(u32(cq, p.CqOff.Tail)) }
	if err := wiUringSubmitAndWait(enter, completed, time.Now().Add(10*time.Second)); err != nil {
		return err
	}
	cqe := p.CqOff.Cqes + (head&*u32(cq, p.CqOff.RingMask))*16
	res := int32(binary.NativeEndian.Uint32(cq[cqe+8:]))
	atomic.StoreUint32(u32(cq, p.CqOff.Head), head+1)
	if res != int32(len(payload)) {
		return fmt.Errorf("IORING_OP_WRITE (fixed file) completed with res %d, want %d", res, len(payload))
	}
	return nil
}

// wiUringSubmitAndWait submits one SQE and waits for a completion. When the
// submit succeeds but the wait is cut short (a signal or task work), the kernel
// returns the submitted count with no error and an empty CQ (#24627), so enter
// again with nothing to submit. EINTR means nothing was submitted: submit again.
func wiUringSubmitAndWait(enter func(toSubmit uintptr) unix.Errno, completed func() bool, deadline time.Time) error {
	toSubmit := uintptr(1)
	for {
		switch errno := enter(toSubmit); errno {
		case 0:
			toSubmit = 0
		case unix.EINTR:
		default:
			return fmt.Errorf("io_uring_enter: %w", errno)
		}
		if completed() {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("io_uring_enter returned with no completion")
		}
	}
}

// --- scenario o: an i_generation change around an outside write ---

const (
	wiFSIocGetVersion = 0x80087601 // FS_IOC_GETVERSION, _IOR('v', 1, long)
	wiFSIocSetVersion = 0x40087602 // FS_IOC_SETVERSION, _IOW('v', 2, long)
)

// wiSetVersionWrite reads path's generation G through an O_RDONLY descriptor,
// tries to set G+1, opens O_WRONLY and writes data, then tries to restore G.
// The ioctl errors are ignored: the attempt is what the ledger must see, and
// tmpfs or a metadata_csum ext4 refuse it. changed reports whether the
// generation really moved.
func wiSetVersionWrite(path, data string) (changed bool, err error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(fd) }()
	g, _ := unix.IoctlGetUint32(fd, wiFSIocGetVersion)
	_ = unix.IoctlSetPointerInt(fd, wiFSIocSetVersion, int(int32(g+1)))
	if now, err := unix.IoctlGetUint32(fd, wiFSIocGetVersion); err == nil && now == g+1 {
		changed = true
	}
	werr := wiWriteTo(path, data)
	_ = unix.IoctlSetPointerInt(fd, wiFSIocSetVersion, int(int32(g)))
	return changed, werr
}
