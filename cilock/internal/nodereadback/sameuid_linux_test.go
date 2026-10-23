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
	"testing"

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

// addThread adds one thread to the fake /proc in place, as a fork would.
func addThread(t *testing.T, key, uid, cg string) {
	t.Helper()
	dir := filepath.Join(procRoot, filepath.Dir(key), "task", filepath.Base(key))
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "status"), []byte("Uid:\t"+uid+"\t"+uid+"\t"+uid+"\t"+uid+"\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup"), []byte("0::"+cg+"\n"), 0o644))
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
// listed, forks a child and exits before it is read. The first pass skips the
// parent as gone and never listed the child; the next pass's list differs,
// so the scan goes again and finds the child.
func TestSameUIDForkExitHandoffIsFoundOnTheNextPass(t *testing.T) {
	fakeProc(t, "rw", map[string][2]string{"1/1": {"0", "/init.scope"}, "400/400": {"7", "/user.slice"}})
	onList(t, func(pass int) {
		if pass == 0 {
			require.NoError(t, os.RemoveAll(filepath.Join(procRoot, "400")))
			addThread(t, "401/401", "7", "/user.slice")
		}
	})
	require.Equal(t, Present, SameUIDOutsideUnit(7, unitCG))
}

// A process of the agent's uid that appears between two scans must never
// produce none-at-launch: the two lists differ, so no pair of scans agrees
// without it, and the pass that lists it reports it.
func TestSameUIDProcessAppearingBetweenScansIsNeverNone(t *testing.T) {
	fakeProc(t, "rw", map[string][2]string{"1/1": {"0", "/init.scope"}, "300/300": {"7", unitCG}})
	onList(t, func(pass int) {
		if pass == 0 {
			addThread(t, "700/700", "7", "/user.slice")
		}
	})
	got := SameUIDOutsideUnit(7, unitCG)
	require.NotEqual(t, NoneAtLaunch, got)
	require.Equal(t, Present, got)
}

// A thread that appears in an existing process after the first scan has
// read that process changes the set as surely as a new process does. The
// hook fires at the second pass, so the first pass has already listed and
// read 500's tasks without it.
func TestSameUIDThreadAppearingBetweenScansIsNeverNone(t *testing.T) {
	fakeProc(t, "rw", map[string][2]string{"1/1": {"0", "/init.scope"}, "500/500": {"5", "/user.slice"}})
	onList(t, func(pass int) {
		if pass == 1 {
			addThread(t, "500/501", "7", "/user.slice")
		}
	})
	require.Equal(t, Present, SameUIDOutsideUnit(7, unitCG))
}

// When no two consecutive scans agree within the bound, the answer is
// unknown, even if every process the scans did see was another uid's.
func TestSameUIDScanThatNeverSettlesIsUnknown(t *testing.T) {
	fakeProc(t, "rw", map[string][2]string{"1/1": {"0", "/init.scope"}})
	passes := 0
	onList(t, func(pass int) {
		passes++
		addThread(t, fmt.Sprintf("%d/%d", 800+pass, 800+pass), "5", "/user.slice")
	})
	require.Equal(t, Unknown, SameUIDOutsideUnit(7, unitCG))
	require.Equal(t, maxScans, passes, "the scan is bounded")
}

// Churn in another uid's processes that settles within the bound still
// yields an answer: the two final scans agree.
func TestSameUIDScanThatSettlesAnswers(t *testing.T) {
	fakeProc(t, "rw", map[string][2]string{"1/1": {"0", "/init.scope"}})
	onList(t, func(pass int) {
		if pass == 0 {
			addThread(t, "900/900", "5", "/user.slice")
		}
	})
	require.Equal(t, NoneAtLaunch, SameUIDOutsideUnit(7, unitCG))
}
