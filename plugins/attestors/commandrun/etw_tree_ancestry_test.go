// jade:ring local

package commandrun

import (
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/etw"
)

func etwAncestryFixture() etw.Result {
	return etw.Result{Procs: []etw.Proc{
		{PID: 10, ParentPID: 1, Root: true, Seq: 1, Image: `C:\w\cmd.exe`, Cmdline: "cmd /c x", Start: 100},
		{PID: 11, ParentPID: 10, Seq: 2, ParentSeq: 1, Image: `C:\w\worker.exe`, Cmdline: "worker", Start: 110},
		// its parent pid is the worker's, and only the classic record of its start survived: no
		// sequence number says which process of that pid it is the child of
		{PID: 12, ParentPID: 11, Image: `C:\w\stranger.exe`, Cmdline: "stranger --token x", Start: 120},
		// a start whose parent sequence number names a process of the tree
		{PID: 13, ParentPID: 11, Seq: 4, ParentSeq: 2, Image: `C:\w\child.exe`, Cmdline: "child", Start: 130},
		// a start whose parent sequence number names a different process of that pid
		{PID: 14, ParentPID: 11, Seq: 5, ParentSeq: 99, Image: `C:\w\other.exe`, Cmdline: "other", Start: 140},
		// a child of the unproven pid 14, whose parent sequence number is a real one: no more proven than its parent
		{PID: 15, ParentPID: 14, Seq: 6, ParentSeq: 5, Image: `C:\w\grand.exe`, Cmdline: "grand", Start: 150},
	}, Stats: etw.Stats{Processes: 6}}
}

// After a loss a descendant's image and command line are emitted only with independent proof of
// ancestry; a classic-only start names the parent's pid and nothing else (review round 54).
func TestBuildETWTreeWithholdsAnUnprovenDescendantAfterALoss(t *testing.T) {
	byPID := func(procs []ProcessInfo, pid int) ProcessInfo {
		for _, p := range procs {
			if p.ProcessID == pid {
				return p
			}
		}
		t.Fatalf("pid %d is not in the tree", pid)
		return ProcessInfo{}
	}
	listed := func(procs []ProcessInfo, pid int) bool {
		for _, p := range procs {
			if p.ProcessID == pid {
				return true
			}
		}
		return false
	}
	procs, dd := buildETWTree(etwBuildInput{Result: etwAncestryFixture()})
	for _, pid := range []int{12, 13, 14, 15} {
		if p := byPID(procs, pid); p.Cmdline == "" || p.Comm == "" {
			t.Errorf("no loss: pid %d lost its image or command line: %+v", pid, p)
		}
	}
	if dd.Unlinked != 0 {
		t.Errorf("no loss: %d processes withheld", dd.Unlinked)
	}
	if dd.Processes != 6 {
		t.Errorf("no loss: the tree's processes are %d, want 6", dd.Processes)
	}
	for name, in := range map[string]etwBuildInput{
		"events":    {Result: etwAncestryFixture(), EventsLost: 2},
		"buffers":   {Result: etwAncestryFixture(), BuffersLost: 1},
		"callbacks": {Result: etwAncestryFixture(), CallbackDropped: 1},
	} {
		procs, dd = buildETWTree(in)
		for _, pid := range []int{12, 14, 15} {
			if listed(procs, pid) {
				t.Errorf("%s lost: pid %d (no proof of ancestry) is listed in the build's processes", name, pid)
			}
		}
		if dd.OutlivedUnconfirmed != 2 {
			t.Errorf("%s lost: %d descendants unconfirmed, want 2: a withheld process is in no survivor count", name, dd.OutlivedUnconfirmed)
		}
		if dd.Processes != 3 {
			t.Errorf("%s lost: the tree's processes are %d, want 3 (the root, pid 11 and pid 13)", name, dd.Processes)
		}
		if p := byPID(procs, 13); p.Cmdline != "child" {
			t.Errorf("%s lost: pid 13 (its parent's sequence number matches) was withheld: %+v", name, p)
		}
		if p := byPID(procs, 10); p.Cmdline == "" {
			t.Errorf("%s lost: the root was withheld", name)
		}
		if p := byPID(procs, 11); p.Cmdline != "worker" {
			t.Errorf("%s lost: pid 11, whose parent sequence number matches the root, was withheld: %+v", name, p)
		}
		if dd.Unlinked != 3 {
			t.Errorf("%s lost: %d withheld, want 3 (counted with the events never linked)", name, dd.Unlinked)
		}
	}
}

// A start is stamped on the tree's monotonic ticks; its wall time is the session's anchor plus the
// distance, never the system clock at the time it is read (review round 54).
func TestBuildETWTreeShowsATimeFromTheSessionsAnchor(t *testing.T) {
	const anchorFT = 132_000_000_000_000_000
	res := etw.Result{Procs: []etw.Proc{{PID: 10, ParentPID: 1, Root: true, Image: `C:\w\cmd.exe`, Start: 5_000}}}
	procs, _ := buildETWTree(etwBuildInput{Result: res, Clock: etw.Anchor{Ticks: 4_000, Filetime: anchorFT}})
	want := etwTime(anchorFT + 1_000)
	if len(procs) != 1 || len(procs[0].SyscallEvents) != 1 || procs[0].SyscallEvents[0].Timestamp != want {
		t.Errorf("the start's time: %+v, want %s", procs, want)
	}
}
