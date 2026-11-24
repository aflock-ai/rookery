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

// jade:ring local

package nodereadback

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

const unitCG = "/system.slice/cilock-agent@x.service"

// fakeProc points the scan at a fake /proc: mountinfo carries procOpts as
// the proc mount's super options, and each thread is "pid/tid": {uid, cgroup}.
func fakeProc(t *testing.T, procOpts string, threads map[string][2]string) {
	t.Helper()
	root := t.TempDir()
	mi := filepath.Join(t.TempDir(), "mountinfo")
	line := fmt.Sprintf("22 1 0:21 / %s rw,nosuid shared:12 - proc proc %s\n", root, procOpts)
	require.NoError(t, os.WriteFile(mi, []byte(line), 0o600))
	for key, th := range threads {
		pid, tid := filepath.Dir(key), filepath.Base(key)
		dir := filepath.Join(root, pid, "task", tid)
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "status"), []byte("Uid:\t"+th[0]+"\t"+th[0]+"\t"+th[0]+"\t"+th[0]+"\n"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup"), []byte("0::"+th[1]+"\n"), 0o644))
		if pid == tid {
			require.NoError(t, os.WriteFile(filepath.Join(root, pid, "status"), []byte("Uid:\t"+th[0]+"\t0\t0\t0\n"), 0o644))
		}
	}
	pidNS(t, root, initPIDNS, initPIDNS)
	sysctl(t, root, "pid_max", "4194304")
	sysctl(t, root, "ns_last_pid", "700")
	oldRoot, oldMI := procRoot, procMountinfo
	procRoot, procMountinfo = root, mi
	t.Cleanup(func() { procRoot, procMountinfo = oldRoot, oldMI })
}

// pidNS points self/ns/pid and 1/ns/pid of the fake /proc at the given
// namespace links; an empty value leaves the link absent.
func pidNS(t *testing.T, root, self, one string) {
	t.Helper()
	for dir, link := range map[string]string{"self": self, "1": one} {
		ns := filepath.Join(root, dir, "ns")
		require.NoError(t, os.MkdirAll(ns, 0o755))
		_ = os.Remove(filepath.Join(ns, "pid"))
		if link != "" {
			require.NoError(t, os.Symlink(link, filepath.Join(ns, "pid")))
		}
	}
}

// sysctl writes one /proc/sys/kernel value of the fake /proc; an empty value
// removes it.
func sysctl(t *testing.T, root, name, value string) {
	t.Helper()
	dir := filepath.Join(root, "sys", "kernel")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	if value == "" {
		require.NoError(t, os.Remove(filepath.Join(dir, name)))
		return
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(value+"\n"), 0o644))
}

// setCounter moves the fake ns_last_pid to tid, as allocating that pid does.
// Every fixture pid is below the starting counter, and every pid a test
// allocates is above the last one. A counter a test made unreadable stays so.
func setCounter(t *testing.T, tid string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(procRoot, "sys", "kernel", "ns_last_pid"))
	if err != nil {
		return
	}
	cur, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return
	}
	n, err := strconv.Atoi(tid)
	require.NoError(t, err)
	require.Greater(t, n, cur, "pids are allocated upward")
	sysctl(t, procRoot, "ns_last_pid", tid)
}

// nextPID is the pid step allocations past the fake ns_last_pid.
func nextPID(t *testing.T, step int) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(procRoot, "sys", "kernel", "ns_last_pid"))
	require.NoError(t, err)
	cur, err := strconv.Atoi(strings.TrimSpace(string(b)))
	require.NoError(t, err)
	return strconv.Itoa(cur + step)
}

func writeThread(t *testing.T, dir, uid, cg string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "status"), []byte("Uid:\t"+uid+"\t"+uid+"\t"+uid+"\t"+uid+"\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup"), []byte("0::"+cg+"\n"), 0o644))
}

// addThread adds one thread to the fake /proc in place, as a fork would,
// moving ns_last_pid to its tid. A new process's leader also answers at
// /proc/<pid> itself, as the kernel's does.
func addThread(t *testing.T, key, uid, cg string) {
	t.Helper()
	pid, tid := filepath.Dir(key), filepath.Base(key)
	setCounter(t, tid)
	writeThread(t, filepath.Join(procRoot, pid, "task", tid), uid, cg)
	if pid == tid {
		writeThread(t, filepath.Join(procRoot, pid), uid, cg)
	}
}

// hiddenThread adds a thread the current pass cannot list: one created in a
// process after the pass read that process's task/. The kernel still answers
// /proc/<tid> for it, so it is readable there, and its pid moves ns_last_pid.
func hiddenThread(t *testing.T, tid, uid, cg string) {
	t.Helper()
	setCounter(t, tid)
	dir := filepath.Join(procRoot, ".hidden", tid)
	writeThread(t, dir, uid, cg)
	require.NoError(t, os.Symlink(dir, filepath.Join(procRoot, tid)))
}

// onList runs fn after each pass lists /proc and before it reads any
// process, which is where a fork or exit lands between two scans.
func onList(t *testing.T, fn func(pass int)) {
	t.Helper()
	old := afterList
	afterList = fn
	t.Cleanup(func() { afterList = old })
}

func TestSameUIDOutsideUnit(t *testing.T) {
	host := map[string][2]string{
		"1/1":     {"0", "/init.scope"},
		"300/300": {"7", unitCG},          // the agent, inside its unit
		"301/301": {"7", unitCG + "/sub"}, // a descendant cgroup of the unit
		"400/400": {"5", "/user.slice"},   // another user, outside
		"500/500": {"5", "/user.slice"},   // a leader with another uid...
		"500/501": {"8", "/user.slice"},   // ...whose worker thread runs as uid 8
		"600/600": {"9", "/system.slice/other"},
	}
	for _, tc := range []struct {
		name string
		opts string
		uid  int
		cg   string
		want string
	}{
		{"none_outside", "rw", 7, unitCG, NoneAtLaunch},
		{"another_process", "rw", 9, unitCG, Present},
		{"only_a_thread_has_the_uid", "rw", 8, unitCG, Present},
		{"hidepid_0_is_a_full_view", "rw,hidepid=0", 7, unitCG, NoneAtLaunch},
		{"hidepid_invisible", "rw,hidepid=invisible", 7, unitCG, Unknown},
		{"hidepid_noaccess", "rw,hidepid=1", 7, unitCG, Unknown},
		{"hidepid_2", "rw,hidepid=2", 7, unitCG, Unknown},
		{"unclean_unit_cgroup", "rw", 7, "/a/../b", Unknown},
		{"relative_unit_cgroup", "rw", 7, "system.slice/x", Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeProc(t, tc.opts, host)
			require.Equal(t, tc.want, SameUIDOutsideUnit(tc.uid, tc.cg))
		})
	}
}

// A view that cannot read PID 1, or a /proc with no proc mount at all, is
// not a full view, whatever else it shows.
func TestSameUIDOutsideUnitIsUnknownWithoutAFullView(t *testing.T) {
	fakeProc(t, "rw", map[string][2]string{"300/300": {"7", unitCG}})
	require.Equal(t, Unknown, SameUIDOutsideUnit(7, unitCG), "no PID 1")
	fakeProc(t, "rw", map[string][2]string{"1/1": {"0", "/init.scope"}})
	require.NoError(t, os.WriteFile(procMountinfo, []byte("22 1 0:21 / /mnt rw - tmpfs tmpfs rw\n"), 0o600))
	require.Equal(t, Unknown, SameUIDOutsideUnit(7, unitCG), "no proc mount at the scanned root")
}

// A thread that exits mid-scan is skipped; one that cannot be read is not.
//
// A thread or process is gone only when its own directory is absent. A
// missing file inside a directory that is still there is a failed read.
func TestSameUIDOutsideUnitSkipsOnlyWhatExited(t *testing.T) {
	base := map[string][2]string{"1/1": {"0", "/init.scope"}, "400/400": {"5", "/user.slice"}, "400/401": {"5", "/user.slice"}}
	for _, tc := range []struct {
		name   string
		remove string // removed under the fake /proc
		write  string // or written with an unparseable status
		want   string
	}{
		{"a_vanished_process", "400", "", NoneAtLaunch},
		{"a_vanished_thread", "400/task/401", "", NoneAtLaunch},
		{"status_missing_in_a_live_thread_dir", "400/task/401/status", "", Unknown},
		{"an_unreadable_status", "", "400/task/401/status", Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeProc(t, "rw", base)
			if tc.remove != "" {
				require.NoError(t, os.RemoveAll(filepath.Join(procRoot, tc.remove)))
			}
			if tc.write != "" {
				require.NoError(t, os.WriteFile(filepath.Join(procRoot, tc.write), []byte("Name:\tx\n"), 0o644))
			}
			require.Equal(t, tc.want, SameUIDOutsideUnit(7, unitCG))
		})
	}
}

// zombieLeader turns process pid of the fake /proc into a thread-group
// leader that has exited while a worker lives on: /proc/<pid> and its status
// stay, task/ is gone. The leader's status and cgroup carry uid and cg.
func zombieLeader(t *testing.T, pid, uid, cg string) {
	t.Helper()
	dir := filepath.Join(procRoot, pid)
	require.NoError(t, os.RemoveAll(filepath.Join(dir, "task")))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "status"), []byte("State:\tZ (zombie)\nUid:\t"+uid+"\t"+uid+"\t"+uid+"\t"+uid+"\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup"), []byte("0::"+cg+"\n"), 0o644))
}

// An exited leader whose worker still runs: /proc/<pid> is there, task/ is
// not. The scan must not take that for an exited process. The leader's own
// status names the agent uid outside the unit, so the answer is present.
func TestSameUIDZombieLeaderWithALiveWorkerIsPresent(t *testing.T) {
	fakeProc(t, "rw", map[string][2]string{"1/1": {"0", "/init.scope"}, "600/600": {"7", "/user.slice"}, "600/601": {"7", "/user.slice"}})
	zombieLeader(t, "600", "7", "/user.slice")
	require.Equal(t, Present, SameUIDOutsideUnit(7, unitCG))
}

// When task/ is missing but /proc/<pid> is present and the leader's status
// does not settle it, the answer is unknown: never none-at-launch.
func TestSameUIDTaskMissingUnderALivePidIsNeverNone(t *testing.T) {
	host := map[string][2]string{"1/1": {"0", "/init.scope"}, "600/600": {"5", "/user.slice"}}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T)
		want  string
	}{
		{"leader_has_another_uid", func(t *testing.T) { zombieLeader(t, "600", "5", "/user.slice") }, Unknown},
		{"leader_in_the_unit", func(t *testing.T) { zombieLeader(t, "600", "7", unitCG) }, Unknown},
		{"leader_status_unreadable", func(t *testing.T) {
			zombieLeader(t, "600", "7", "/user.slice")
			require.NoError(t, os.Remove(filepath.Join(procRoot, "600", "status")))
		}, Unknown},
		{"leader_cgroup_unreadable", func(t *testing.T) {
			zombieLeader(t, "600", "7", "/user.slice")
			require.NoError(t, os.Remove(filepath.Join(procRoot, "600", "cgroup")))
		}, Unknown},
		{"leader_outside_with_the_uid", func(t *testing.T) { zombieLeader(t, "600", "7", "/user.slice") }, Present},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeProc(t, "rw", host)
			tc.setup(t)
			got := SameUIDOutsideUnit(7, unitCG)
			require.NotEqual(t, NoneAtLaunch, got)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestUidsOfReadsAllFourIDsAndRefusesTheRest(t *testing.T) {
	ids, err := uidsOf([]byte("Name:\tx\nUid:\t1001\t1002\t1003\t1004\nGid:\t1\t1\t1\t1\n"))
	require.NoError(t, err)
	require.Equal(t, [4]uint64{1001, 1002, 1003, 1004}, ids)
	for _, tc := range []struct{ name, status string }{
		{"no_uid", "Name:\tx\n"},
		{"three_ids", "Uid:\t1\t2\t3\n"},
		{"not_a_uid", "Uid:\t1\t2\t3\tx\n"},
		{"too_big", "Uid:\t1\t2\t3\t99999999999\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := uidsOf([]byte(tc.status))
			require.Error(t, err)
		})
	}
}

// A /proc that belongs to a private PID namespace can be hidepid=0 with a
// readable PID 1 and still hide every host process. The scan answers only
// when this process, read through that /proc's self link, is in the init
// namespace; PID 1's own link plays no part (see the next test).
func TestSameUIDOutsideUnitIsUnknownOutsideTheHostPIDNamespace(t *testing.T) {
	host := map[string][2]string{"1/1": {"0", "/init.scope"}, "300/300": {"7", unitCG}}
	for _, tc := range []struct{ name, self, one string }{
		{"private_ns_own_pid1", "pid:[4026532201]", "pid:[4026532201]"},
		{"private_self_host_pid1", "pid:[4026532201]", initPIDNS},
		{"private_self_no_pid1_link", "pid:[4026532201]", ""},
		{"no_self_link", "", initPIDNS},
		{"no_links_at_all", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeProc(t, "rw", host)
			pidNS(t, procRoot, tc.self, tc.one)
			require.Equal(t, Unknown, SameUIDOutsideUnit(7, unitCG))
		})
	}
}

// The node serves as an unprivileged account, and the kernel answers a
// readlink of /proc/1/ns/pid only to a reader with ptrace read access to PID 1
// (root's init), so that link is unreadable on every real node (#15246). The
// scan must still answer both ways from what such a reader can see.
func TestSameUIDOutsideUnitAnswersWhenPID1NamespaceIsUnreadable(t *testing.T) {
	host := map[string][2]string{
		"1/1":     {"0", "/init.scope"},
		"300/300": {"7", unitCG},
		"600/600": {"9", "/system.slice/other"},
	}
	for _, tc := range []struct {
		name string
		uid  int
		want string
	}{
		{"dedicated_uid_is_none", 7, NoneAtLaunch},
		{"same_uid_outside_is_present", 9, Present},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeProc(t, "rw", host)
			pidNS(t, procRoot, initPIDNS, "")
			require.Equal(t, tc.want, SameUIDOutsideUnit(tc.uid, unitCG))
		})
	}
}

// unusedUID is a uid no process runs as on any host this test meets.
const unusedUID = 3999999999

// The real kernel, read as whoever runs the test. On a node that is the
// unprivileged serve account, so this reproduces #15246 only when run as a
// user other than root; as root it passes either way. It needs the host PID
// namespace, so a container without --pid=host skips it.
func TestSameUIDOutsideUnitOnTheRealProc(t *testing.T) {
	if l, err := os.Readlink("/proc/self/ns/pid"); err != nil || l != initPIDNS {
		t.Skip("not in the host PID namespace")
	}
	if !fullView() {
		t.Skip("/proc hides processes from this reader (hidepid)")
	}
	const noUnit = "/cilock-test.slice/no-such-unit.service"
	// This test and the sleeper run as this uid outside that unit. A busy host
	// can make a scan unknown, never the other answer, so each case retries
	// only while the answer is unknown.
	sleeper := exec.Command("sleep", "60")
	require.NoError(t, sleeper.Start())
	t.Cleanup(func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() })
	settle := func(uid int) string {
		got := Unknown
		for i := 0; i < 10 && got == Unknown; i++ {
			got = SameUIDOutsideUnit(uid, noUnit)
		}
		return got
	}
	require.Equal(t, Present, settle(os.Getuid()), "this uid runs outside the unit")
	// A host churning processes (a concurrent test ring) never gives two equal
	// scans, so none-at-launch cannot be required here; the fake-tree test
	// holds that answer. What must never happen is a phantom present.
	require.NotEqual(t, Present, settle(unusedUID), "nothing runs as this uid")
}

// The fork/exit handoff: a process of the agent's uid outside the unit is
// listed, forks a child and exits before it is read. The pass skips the
// parent as gone and never listed the child, but the child's pid moved
// ns_last_pid, so catchUp reads it.
func TestSameUIDForkExitHandoffIsFound(t *testing.T) {
	fakeProc(t, "rw", map[string][2]string{"1/1": {"0", "/init.scope"}, "400/400": {"7", "/user.slice"}})
	onList(t, func(pass int) {
		if pass == 0 {
			require.NoError(t, os.RemoveAll(filepath.Join(procRoot, "400")))
			addThread(t, "701/701", "7", "/user.slice")
		}
	})
	require.Equal(t, Present, SameUIDOutsideUnit(7, unitCG))
}

// A process of the agent's uid that appears mid-pass must never produce
// none-at-launch.
func TestSameUIDProcessAppearingMidPassIsNeverNone(t *testing.T) {
	fakeProc(t, "rw", map[string][2]string{"1/1": {"0", "/init.scope"}, "300/300": {"7", unitCG}})
	onList(t, func(pass int) {
		if pass == 0 {
			addThread(t, "710/710", "7", "/user.slice")
		}
	})
	got := SameUIDOutsideUnit(7, unitCG)
	require.NotEqual(t, NoneAtLaunch, got)
	require.Equal(t, Present, got)
}

// A thread created in a process after the pass read it is in no listing the
// pass made. catchUp reads it at /proc/<tid> in the same pass, without
// waiting for a second scan (#15252).
func TestSameUIDCatchUpReadsAThreadThePassCouldNotList(t *testing.T) {
	fakeProc(t, "rw", map[string][2]string{"1/1": {"0", "/init.scope"}, "500/500": {"5", "/user.slice"}})
	passes := 0
	onList(t, func(pass int) {
		passes++
		if pass == 0 {
			hiddenThread(t, "720", "7", "/user.slice")
		}
	})
	require.Equal(t, Present, SameUIDOutsideUnit(7, unitCG))
	require.Equal(t, 1, passes, "found by catchUp, not by a later pass")
}

// forkChurn adds a process of another uid in every pass, after the listing,
// so no two passes list the same threads and the two-scan proof never holds.
// The 100 pids each pass allocates are all read by catchUp, which then
// answers. A test that pushes the counter past those pids uses nextPID.
func forkChurn(t *testing.T) *int {
	t.Helper()
	fakeProc(t, "rw", map[string][2]string{"1/1": {"0", "/init.scope"}, "300/300": {"7", unitCG}})
	passes := 0
	onList(t, func(pass int) {
		passes++
		pid := strconv.Itoa(800 + 100*pass)
		addThread(t, pid+"/"+pid, "5", "/user.slice")
	})
	return &passes
}

// A host forking on every pass still answers: catchUp reads every pid the
// pass could have missed, and the counter rests (#15252).
func TestSameUIDForkChurnIsAnsweredByCatchUp(t *testing.T) {
	passes := forkChurn(t)
	require.Equal(t, NoneAtLaunch, SameUIDOutsideUnit(7, unitCG))
	require.Equal(t, 1, *passes)
	forkChurn(t)
	require.Equal(t, Present, SameUIDOutsideUnit(5, unitCG))
}

// A counter that never rests within maxCatchUp rounds, while the passes never
// agree either, is unknown, and both loops are bounded.
func TestSameUIDCatchUpThatNeverRestsIsUnknown(t *testing.T) {
	passes := forkChurn(t)
	rounds := 0
	old := afterProbe
	afterProbe = func(int) {
		rounds++
		pid := nextPID(t, 1)
		addThread(t, pid+"/"+pid, "5", "/user.slice")
	}
	t.Cleanup(func() { afterProbe = old })
	require.Equal(t, Unknown, SameUIDOutsideUnit(7, unitCG))
	require.Equal(t, maxScans, *passes)
	require.Equal(t, maxScans*maxCatchUp, rounds)
}

// Churn in another uid's processes that settles within the bound still
// yields an answer.
func TestSameUIDScanThatSettlesAnswers(t *testing.T) {
	fakeProc(t, "rw", map[string][2]string{"1/1": {"0", "/init.scope"}})
	onList(t, func(pass int) {
		if pass == 0 {
			addThread(t, "900/900", "5", "/user.slice")
		}
	})
	require.Equal(t, NoneAtLaunch, SameUIDOutsideUnit(7, unitCG))
}

// exitChurn removes one other-uid process per pass, after the listing, so no
// two passes list the same threads while no pid is allocated.
func exitChurn(t *testing.T) {
	t.Helper()
	host := map[string][2]string{"1/1": {"0", "/init.scope"}, "300/300": {"7", unitCG}}
	for i := range maxScans {
		pid := strconv.Itoa(600 + i)
		host[pid+"/"+pid] = [2]string{"5", "/user.slice"}
	}
	fakeProc(t, "rw", host)
	onList(t, func(pass int) {
		require.NoError(t, os.RemoveAll(filepath.Join(procRoot, strconv.Itoa(600+pass))))
	})
}

// Exits allocate no pid: a pass over which ns_last_pid did not move saw every
// thread that existed during it, so it answers on its own (#15252).
func TestSameUIDPassWithNoPidAllocatedAnswersUnderExitChurn(t *testing.T) {
	exitChurn(t)
	require.Equal(t, NoneAtLaunch, SameUIDOutsideUnit(7, unitCG))
	exitChurn(t)
	require.Equal(t, Present, SameUIDOutsideUnit(5, unitCG), "the counter never hides a process the pass read")
}

// Each bound on catchUp fails closed. The host forks every pass, so without
// catchUp nothing settles: whatever trips a bound leaves the answer unknown,
// never none.
func TestSameUIDCatchUpFailsClosed(t *testing.T) {
	setVar := func(t *testing.T, v *int64, to int64) {
		old := *v
		*v = to
		t.Cleanup(func() { *v = old })
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T)
	}{
		{"no_ns_last_pid", func(t *testing.T) { sysctl(t, procRoot, "ns_last_pid", "") }},
		{"unparseable_ns_last_pid", func(t *testing.T) { sysctl(t, procRoot, "ns_last_pid", "x") }},
		{"no_pid_max", func(t *testing.T) { sysctl(t, procRoot, "pid_max", "") }},
		{"small_pid_max", func(t *testing.T) { sysctl(t, procRoot, "pid_max", "32768") }},
		{"interval_over_cap", func(t *testing.T) { setVar(t, &maxCatchUpPIDs, 50) }},
		{"slow_total", func(t *testing.T) {
			old := maxCounterPass
			maxCounterPass = 0
			t.Cleanup(func() { maxCounterPass = old })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forkChurn(t)
			tc.setup(t)
			require.Equal(t, Unknown, SameUIDOutsideUnit(7, unitCG))
		})
	}
}

// The kernel advances ns_last_pid when it allocates a pid, but the task shows
// in /proc only once fork attaches it. A child allocated before the pass read
// the counter, published after the listing, whose parent was listed and
// exited before being read, has a pid catchUp's interval never reaches. The
// re-listing catchUp makes after its probes finds it (Codex, PR #15285).
func TestSameUIDChildPublishedAfterTheListingIsFound(t *testing.T) {
	fakeProc(t, "rw", map[string][2]string{"1/1": {"0", "/init.scope"}, "400/400": {"7", "/user.slice"}})
	onList(t, func(pass int) {
		if pass == 0 {
			require.NoError(t, os.RemoveAll(filepath.Join(procRoot, "400")))
			// pid 650 was allocated before the counter read (700): publish
			// it without moving the counter.
			writeThread(t, filepath.Join(procRoot, "650", "task", "650"), "7", "/user.slice")
			writeThread(t, filepath.Join(procRoot, "650"), "7", "/user.slice")
		}
	})
	got := SameUIDOutsideUnit(7, unitCG)
	require.NotEqual(t, NoneAtLaunch, got)
	require.Equal(t, Present, got)
}

// onScan runs fn after a pass's last read and before catchUp, which is where
// a task published late lands.
func onScan(t *testing.T, fn func(pass int)) {
	t.Helper()
	old := afterScan
	afterScan = fn
	t.Cleanup(func() { afterScan = old })
}

// A pid catchUp probed while it was allocated but not yet published is not
// read: it must stay eligible, so the next re-listing reads it once it shows
// (Codex round 2, PR #15285).
func TestSameUIDAbsentProbeThatPublishesLaterIsRead(t *testing.T) {
	fakeProc(t, "rw", map[string][2]string{"1/1": {"0", "/init.scope"}})
	onScan(t, func(pass int) {
		if pass == 0 {
			setCounter(t, "720") // allocated, not yet in /proc
		}
	})
	old := afterProbe
	afterProbe = func(round int) {
		if round == 0 {
			writeThread(t, filepath.Join(procRoot, "720", "task", "720"), "7", "/user.slice")
			writeThread(t, filepath.Join(procRoot, "720"), "7", "/user.slice")
		}
	}
	t.Cleanup(func() { afterProbe = old })
	got := SameUIDOutsideUnit(7, unitCG)
	require.NotEqual(t, NoneAtLaunch, got)
	require.Equal(t, Present, got)
}

// A thread of the uid outside the unit, in a process the pass listed, clones
// a sibling allocated before the counter read and exits before it is read;
// the sibling is published after the pass read that process's task/. It is
// below the probed interval and has no top-level /proc entry, so only
// re-listing each process's task/ finds it (Codex round 2, PR #15285).
func TestSameUIDLateSiblingThreadIsRead(t *testing.T) {
	fakeProc(t, "rw", map[string][2]string{"1/1": {"0", "/init.scope"}, "500/500": {"5", "/user.slice"}, "500/501": {"7", "/user.slice"}})
	onList(t, func(pass int) {
		if pass == 0 {
			require.NoError(t, os.RemoveAll(filepath.Join(procRoot, "500", "task", "501")))
		}
	})
	onScan(t, func(pass int) {
		if pass == 0 {
			writeThread(t, filepath.Join(procRoot, "500", "task", "502"), "7", "/user.slice")
		}
	})
	got := SameUIDOutsideUnit(7, unitCG)
	require.NotEqual(t, NoneAtLaunch, got)
	require.Equal(t, Present, got)
}

// The time bound holds for the round that answers, not only the rounds that
// start: a final round that outlasts maxCounterPass is unknown (Codex round
// 2, PR #15285). Exit churn keeps the two-scan proof from settling instead.
func TestSameUIDCatchUpChecksTheTimeBoundBeforeAnswering(t *testing.T) {
	exitChurn(t)
	oldMax, oldProbe := maxCounterPass, afterProbe
	afterProbe = func(int) { maxCounterPass = 0 }
	t.Cleanup(func() { maxCounterPass, afterProbe = oldMax, oldProbe })
	require.Equal(t, Unknown, SameUIDOutsideUnit(7, unitCG))
}

// ProcView names the first reason a scan from this view could not answer
// none-at-launch, in the order SameUIDOutsideUnit checks them (#15247).
func TestProcViewNamesWhatAScanCannotSee(t *testing.T) {
	host := map[string][2]string{"1/1": {"0", "/init.scope"}}
	for _, tc := range []struct {
		name, opts string
		change     func(t *testing.T)
		want       string
	}{
		{"full", "rw", func(*testing.T) {}, nodeevidence.ProcViewFull},
		{"hidepid_off", "rw,hidepid=off", func(*testing.T) {}, nodeevidence.ProcViewFull},
		{"hidepid_2", "rw,hidepid=2", func(*testing.T) {}, nodeevidence.ProcViewHidepid},
		{"hidepid_invisible", "rw,hidepid=invisible", func(*testing.T) {}, nodeevidence.ProcViewHidepid},
		{"private_pid_namespace", "rw,hidepid=2", func(t *testing.T) { pidNS(t, procRoot, "pid:[4026532201]", initPIDNS) },
			nodeevidence.ProcViewPrivatePIDNamespace},
		{"no_pid1", "rw", func(t *testing.T) { require.NoError(t, os.RemoveAll(filepath.Join(procRoot, "1", "status"))) },
			nodeevidence.ProcViewPID1Unreadable},
		{"no_proc_mount", "rw", func(t *testing.T) {
			require.NoError(t, os.WriteFile(procMountinfo, []byte("22 1 0:21 / /mnt rw - tmpfs tmpfs rw\n"), 0o600))
		}, nodeevidence.ProcViewNoProcMount},
		{"no_mountinfo", "rw", func(t *testing.T) { require.NoError(t, os.Remove(procMountinfo)) },
			nodeevidence.ProcViewMountinfoUnreadable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeProc(t, tc.opts, host)
			tc.change(t)
			require.Equal(t, tc.want, ProcView())
			require.Equal(t, tc.want == nodeevidence.ProcViewFull, hostPIDNS() && fullView(), "ProcView agrees with the scan's own gate")
		})
	}
}
