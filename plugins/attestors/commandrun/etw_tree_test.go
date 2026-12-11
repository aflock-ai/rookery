// jade:ring local
package commandrun

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/etw"
)

func etwFixture(dir string) etw.Result {
	return etw.Result{
		Procs: []etw.Proc{
			{PID: 10, ParentPID: 1, Root: true, Seq: 1, Image: `C:\w\cmd.exe`, Cmdline: "cmd /c x", Start: 132000000000000000,
				Opens: []etw.Open{
					{Path: filepath.Join(dir, "in.txt"), Read: true, ConfirmedRead: true, Confirmed: true, Count: 1, First: 132000000000000100, FirstRead: 132000000000000200},
					{Path: filepath.Join(dir, "out.txt"), Wrote: true, Confirmed: true, Count: 1},
					{Path: filepath.Join(dir, "attempt.txt"), WriteAttempted: true, Count: 1},
					{Path: dir, Dir: true, Read: false, Confirmed: true},
					{Path: filepath.Join(dir, "gone.txt"), Read: true, ConfirmedRead: true, Confirmed: true, Count: 1},
					{Path: filepath.Join(dir, "maybe.txt"), Read: true, Count: 1, Unconfirmed: true},
				}},
			{PID: 11, ParentPID: 10, Seq: 2, ParentSeq: 1, Image: "findstr.exe", Cmdline: "findstr beta"}, // its parent is proven by sequence number: this fixture lost events
		},
		Stats: etw.Stats{Events: 50, Processes: 2, LostEvents: 1, Undecodable: 2, UnlinkedEvents: 3, UnlinkedPIDs: 1, OrphanFileOps: 1, OpensUnconfirmed: 1, CmdlinesUnread: 1},
	}
}

// The collector opens no file and signs no read or digest: the tree and the exec
// image paths only, and every open that may have read is named unhashed.
func TestBuildETWTreeSignsNoReadEvidence(t *testing.T) {
	dir := t.TempDir()
	// The files exist and are readable: a digest here would be a choice, not a limit.
	for name, body := range map[string]string{"cmd.exe": "image", "in.txt": "alpha", "maybe.txt": "m"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mapPath := func(s string) (string, bool) { return s, strings.Contains(s, `\`) }
	procs, dd := buildETWTree(etwBuildInput{Result: etwFixture(dir), MapPath: mapPath, Session: "s", Providers: []string{"a"}, Classic: true})
	if len(procs) != 2 || procs[0].ProcessID != 10 || procs[1].ParentPID != 10 {
		t.Fatalf("procs %+v", procs)
	}
	root := procs[0]
	if root.Program != `C:\w\cmd.exe` || root.Cmdline != "cmd /c x" || len(root.ProgramDigest) != 0 || len(root.OpenedFiles) != 0 || len(root.ExeDigest) != 0 {
		t.Fatalf("the generic digest fields must stay empty on this backend: %+v", root)
	}
	for _, e := range root.SyscallEvents {
		if e.Syscall != "execve" || len(e.PathDigestAtCollectorOpen) != 0 || e.DigestSource != "" {
			t.Fatalf("only an unhashed exec event is signed: %+v", e)
		}
	}
	if len(root.SyscallEvents) != 1 || root.SyscallEvents[0].Path != `C:\w\cmd.exe` {
		t.Fatalf("exec events %+v", root.SyscallEvents)
	}
	// in.txt, gone.txt and maybe.txt may have read; out.txt (a write) and the directory did not.
	// The two confirmed reads are windows-read-evidence-disabled; maybe.txt, which no
	// completion confirmed, is listed as such and is not counted.
	if len(root.UnhashedOpens) != 3 {
		t.Fatalf("unhashed %+v", root.UnhashedOpens)
	}
	for _, u := range root.UnhashedOpens {
		want := "windows-read-evidence-disabled"
		if strings.HasSuffix(u.Path, "maybe.txt") {
			want = "completion-unconfirmed"
		}
		if !strings.HasPrefix(u.Reason, want) {
			t.Fatalf("reason %+v, want %s", u, want)
		}
	}
	// Both images are unhashed; the basename-only one has no path (only Comm), and its opens would still be listed.
	if procs[1].Program != "" || procs[1].Comm != "findstr.exe" || len(procs[1].SyscallEvents) != 0 || dd.ImagesUnmapped != 1 || dd.ImagesUnhashed != 2 || dd.ReadsUnhashed != 2 {
		t.Fatalf("proc %+v diag %+v", procs[1], dd)
	}
	if dd.EventsLost != 1 || dd.Undecodable != 2 || dd.Unlinked != 3 || dd.OrphanFileOps != 2 || dd.CmdlinesUnread != 1 || dd.Opens != 4 || dd.WritesObserved != 1 || dd.WritesUnconfirmed != 1 || dd.ReadsUnhashed != 2 {
		t.Fatalf("diag %+v", dd)
	}
}

func TestETWTimeFromFiletime(t *testing.T) {
	if got := etwTime(116444736000000000 + 10_000_000); got != "1970-01-01T00:00:01Z" {
		t.Fatalf("%q", got)
	}
	if etwTime(5) != "" {
		t.Fatal("a pre-1970 time must be empty")
	}
}

// A descendant that left before the first job poll still outlived the root.
func TestBuildETWTreeCountsDescendantsThatOutlivedTheRoot(t *testing.T) {
	res := etw.Result{Procs: []etw.Proc{
		{PID: 1, Root: true, Image: "r.exe", Start: 10, Stop: 100, Exited: true},
		{PID: 2, ParentPID: 1, Image: "a.exe", Start: 20, Stop: 90, Exited: true},  // ended before the root
		{PID: 3, ParentPID: 1, Image: "b.exe", Start: 30, Stop: 150, Exited: true}, // ended after it
		{PID: 4, ParentPID: 1, Image: "c.exe", Start: 40},                          // never seen to end
	}}
	_, dd := buildETWTree(etwBuildInput{Result: res})
	if dd.Outlived != 1 || dd.OutlivedUnconfirmed != 1 {
		t.Fatalf("outlived = %d unconfirmed = %d, want 1 observed survivor and 1 unconfirmed", dd.Outlived, dd.OutlivedUnconfirmed)
	}
}

// A network path, a reparse path and a directory are no different from any other
// open here: none is opened, none carries a digest, each is one unhashed open.
func TestBuildETWTreeOpensNothingWhateverThePath(t *testing.T) {
	forms := []string{`\\server\share\f.h`, `\\?\UNC\server\share\f.h`, `\\.\UNC\server\share\f.h`,
		`\\?\GLOBALROOT\Device\Mup\server\share\f.h`, `\\;LanmanRedirector\;Z:0000000000012345\server\share\f.h`,
		`C:\w\link\f.h`, `C:\w\gen`}
	for _, form := range forms {
		res := etw.Result{Procs: []etw.Proc{{PID: 1, Image: form, Opens: []etw.Open{{Path: form, Read: true, ConfirmedRead: true, Dir: true}}}}}
		procs, dd := buildETWTree(etwBuildInput{Result: res})
		if dd.ReadsUnhashed != 1 || dd.ImagesUnhashed != 1 || len(procs[0].UnhashedOpens) != 1 ||
			!strings.HasPrefix(procs[0].UnhashedOpens[0].Reason, "windows-read-evidence-disabled") {
			t.Errorf("%s: diag %+v unhashed %+v", form, dd, procs[0].UnhashedOpens)
		}
		for _, e := range procs[0].SyscallEvents {
			if len(e.PathDigestAtCollectorOpen) != 0 || e.Syscall == "file-read-data" {
				t.Errorf("%s: signed evidence from an open: %+v", form, e)
			}
		}
	}
}

// A path that is only a directory (never read as a file) is no read.
func TestBuildETWTreePureDirectoryOpenIsNotARead(t *testing.T) {
	res := etw.Result{Procs: []etw.Proc{{PID: 1, Image: "x.exe", Opens: []etw.Open{{Path: `C:\w`, Dir: true}}}}}
	procs, dd := buildETWTree(etwBuildInput{Result: res})
	if len(procs[0].UnhashedOpens) != 0 || dd.ReadsUnhashed != 0 {
		t.Fatalf("%+v %+v", procs[0].UnhashedOpens, dd)
	}
}

// A grandchild launched after the root exited was not alive at the root's exit:
// only the child that was is counted, and one with no stop event is counted and
// reported as unconfirmed.
func TestBuildETWTreeDoesNotCountADescendantStartedAfterTheRootExited(t *testing.T) {
	res := etw.Result{Procs: []etw.Proc{
		{PID: 1, Root: true, Image: "r.exe", Start: 10, Stop: 100, Exited: true},
		{PID: 2, ParentPID: 1, Image: "child.exe", Start: 20, Stop: 150, Exited: true},  // alive at the root exit
		{PID: 3, ParentPID: 2, Image: "grand.exe", Start: 120, Stop: 160, Exited: true}, // started after it
		{PID: 4, ParentPID: 1, Image: "nostop.exe", Start: 30},                          // no stop event
		{PID: 5, ParentPID: 2, Image: "latenostop.exe", Start: 130},                     // started after, never stopped
	}}
	_, dd := buildETWTree(etwBuildInput{Result: res})
	if dd.Outlived != 1 || dd.OutlivedUnconfirmed != 1 {
		t.Fatalf("outlived=%d unconfirmed=%d, want 1 and 1", dd.Outlived, dd.OutlivedUnconfirmed)
	}
}

// A kernel name that is not confidently a path is signed as no path at all: the
// process stays, its image is counted unhashed and unmapped, and no execve event
// carries an invalid path.
func TestBuildETWTreeSignsNoPathForAnUnmappableImage(t *testing.T) {
	for _, image := range []string{`\Device\Mup\server`, `\Device\HarddiskVolume9`, `\\;Z:0000000000012345\server\share\tool.exe`} {
		res := etw.Result{Procs: []etw.Proc{{PID: 1, Root: true, Image: image}}}
		mapPath := func(string) (string, bool) { return "", false }
		procs, dd := buildETWTree(etwBuildInput{Result: res, MapPath: mapPath})
		if len(procs) != 1 || procs[0].Program != "" || len(procs[0].SyscallEvents) != 0 || dd.ImagesUnmapped != 1 || dd.ImagesUnhashed != 1 {
			t.Errorf("%s: procs %+v diag %+v", image, procs, dd)
		}
	}
}

// The signed outlived count is the tree's when the root's stop was seen: the job's
// first reading can include a grandchild launched after the root exited.
func TestBuildETWTreeOutlivedIsTheTreesCountWhenTheRootStopWasSeen(t *testing.T) {
	res := etw.Result{Procs: []etw.Proc{
		{PID: 1, Root: true, Image: "r.exe", Start: 10, Stop: 100, Exited: true},
		{PID: 2, ParentPID: 1, Image: "child.exe", Start: 20, Stop: 150, Exited: true},
		{PID: 3, ParentPID: 2, Image: "grand.exe", Start: 120, Stop: 160, Exited: true},
	}}
	_, dd := buildETWTree(etwBuildInput{Result: res, Outlived: 2})
	if dd.Outlived != 1 || dd.JobActiveAtFirstPoll != 2 {
		t.Fatalf("outlived=%d job=%d, want 1 and 2", dd.Outlived, dd.JobActiveAtFirstPoll)
	}
	// The root's stop never seen: the job's count is all there is.
	res = etw.Result{Procs: []etw.Proc{{PID: 1, Root: true, Image: "r.exe", Start: 10}}}
	_, dd = buildETWTree(etwBuildInput{Result: res, Outlived: 2})
	if dd.Outlived != 0 || dd.JobActiveAtFirstPoll != 2 || dd.OutlivedUnconfirmed != 0 || dd.OutlivedJobExcess != 2 {
		t.Fatalf("outlived=%d job=%d unconfirmed=%d excess=%d, want 0, 2, 0 and 2 (no linked descendant: the whole reading is unexplained)", dd.Outlived, dd.JobActiveAtFirstPoll, dd.OutlivedUnconfirmed, dd.OutlivedJobExcess)
	}
}

// An unmapped image costs only its own exec path: the process's opens, reads and
// writes are still counted and listed.
func TestBuildETWTreeAnUnmappedImageStillCountsItsOpens(t *testing.T) {
	res := etw.Result{Procs: []etw.Proc{{PID: 1, Root: true, Image: `\Device\CdRom0\tool.exe`, Opens: []etw.Open{
		{Path: `C:\w\in.h`, Read: true, ConfirmedRead: true, Confirmed: true},
		{Path: `C:\w\out.o`, Wrote: true, Confirmed: true},
	}}}}
	procs, dd := buildETWTree(etwBuildInput{Result: res, MapPath: func(string) (string, bool) { return "", false }})
	if procs[0].Program != "" || len(procs[0].SyscallEvents) != 0 || len(procs[0].UnhashedOpens) != 1 || procs[0].UnhashedOpens[0].Path != `C:\w\in.h` ||
		dd.Opens != 2 || dd.WritesObserved != 1 || dd.ReadsUnhashed != 1 || dd.ImagesUnmapped != 1 {
		t.Fatalf("procs %+v diag %+v", procs[0], dd)
	}
}

// The tree and the job disagree: ETW dropped a helper's start event, the job holds
// one process and the tree none. The tree's count is the lower bound, the excess is
// recorded, and the survivor gap is declared (not omitted); a grandchild the tree
// saw start after the root exited does not count as an excess.
func TestBuildETWTreeAJobSurvivorTheTreeNeverSawIsDeclared(t *testing.T) {
	res := etw.Result{Procs: []etw.Proc{{PID: 1, Root: true, Image: "r.exe", Start: 10, Stop: 100, Exited: true}}}
	_, dd := buildETWTree(etwBuildInput{Result: res, Outlived: 1})
	if dd.Outlived != 0 || dd.OutlivedJobExcess != 1 {
		t.Fatalf("outlived=%d excess=%d, want 0 and 1", dd.Outlived, dd.OutlivedJobExcess)
	}
	var got []string
	deriveWindowsETWCoverage(dd, func(k string, _ uint64, _ string) { got = append(got, k) }, func(k string, n uint64, _ string) {
		if n > 0 {
			got = append(got, k)
		}
	})
	// A job process the tree cannot account for is not signed as a survivor: it is
	// under the unconfirmed-descendants gap, with its own count.
	if slices.Contains(got, GapDescendantsOutlived) || !slices.Contains(got, GapDescendantsUnconfirmed) {
		t.Fatalf("the job-only count must be under the unconfirmed gap, not the survivor gap: %v", got)
	}
	// child + a grandchild started after the root exited, job = 2: nothing unaccounted for.
	res2 := etw.Result{Procs: []etw.Proc{
		{PID: 1, Root: true, Image: "r.exe", Start: 10, Stop: 100, Exited: true},
		{PID: 2, ParentPID: 1, Image: "child.exe", Start: 20, Stop: 150, Exited: true},
		{PID: 3, ParentPID: 2, Image: "grand.exe", Start: 120, Stop: 160, Exited: true},
	}}
	_, dd2 := buildETWTree(etwBuildInput{Result: res2, Outlived: 2})
	if dd2.Outlived != 1 || dd2.OutlivedJobExcess != 0 {
		t.Fatalf("outlived=%d excess=%d, want 1 and 0", dd2.Outlived, dd2.OutlivedJobExcess)
	}
}

// The root's exit was seen, a child's stop event was dropped (it may have ended
// before the root did), and the job held nothing: no survivor is signed. The missing
// stop is an unconfirmed descendant, under its own gap, and the survivor gap is not
// declared.
func TestBuildETWTreeAMissingChildStopIsUnconfirmedNotASurvivor(t *testing.T) {
	res := etw.Result{Procs: []etw.Proc{
		{PID: 1, Root: true, Image: "r.exe", Start: 10, Stop: 100, Exited: true},
		{PID: 2, ParentPID: 1, Image: "child.exe", Start: 20}, // no stop event
	}}
	_, dd := buildETWTree(etwBuildInput{Result: res, Outlived: 0})
	if dd.Outlived != 0 || dd.OutlivedUnconfirmed != 1 || dd.OutlivedJobExcess != 0 {
		t.Fatalf("outlived=%d unconfirmed=%d excess=%d, want 0, 1 and 0", dd.Outlived, dd.OutlivedUnconfirmed, dd.OutlivedJobExcess)
	}
	var got []string
	deriveWindowsETWCoverage(dd, func(k string, _ uint64, _ string) { got = append(got, k) }, func(k string, n uint64, _ string) {
		if n > 0 {
			got = append(got, k)
		}
	})
	if slices.Contains(got, GapDescendantsOutlived) {
		t.Fatalf("a survivor was declared for a process that may have ended: %v", got)
	}
	if !slices.Contains(got, GapDescendantsUnconfirmed) {
		t.Fatalf("the unconfirmed-descendant gap is missing: %v", got)
	}
}

// A known child whose stop was missed accounts for the job's one process: it is
// unconfirmed, and the job has nothing unexplained left (excess 0).
func TestBuildETWTreeAKnownChildExplainsTheJobPoll(t *testing.T) {
	res := etw.Result{Procs: []etw.Proc{
		{PID: 1, Root: true, Image: "r.exe", Start: 10, Stop: 100, Exited: true},
		{PID: 2, ParentPID: 1, Image: "child.exe", Start: 20}, // no stop event
	}}
	_, dd := buildETWTree(etwBuildInput{Result: res, Outlived: 1})
	if dd.Outlived != 0 || dd.OutlivedUnconfirmed != 1 || dd.OutlivedJobExcess != 0 {
		t.Fatalf("outlived=%d unconfirmed=%d excess=%d, want 0, 1 and 0", dd.Outlived, dd.OutlivedUnconfirmed, dd.OutlivedJobExcess)
	}
	// Two in the job, one known child: one is unexplained.
	_, dd = buildETWTree(etwBuildInput{Result: res, Outlived: 2})
	if dd.OutlivedJobExcess != 1 {
		t.Fatalf("excess=%d, want 1", dd.OutlivedJobExcess)
	}
}

// A worker that exited before the root, whose stop was lost along with the start of an unrelated
// process that reused its pid, must not be signed as a survivor because the unrelated process's stop
// came after the root's: after a loss a stop is not tied to its incarnation, so such a worker is an
// unconfirmed survivor, never an observed one (review round 53).
func TestBuildETWTreeAStopAfterALossIsNotAnObservedSurvivor(t *testing.T) {
	res := etw.Result{Procs: []etw.Proc{
		{PID: 1, Root: true, Seq: 1, Image: "r.exe", Start: 10, Stop: 100, Exited: true},
		{PID: 2, ParentPID: 1, Seq: 2, ParentSeq: 1, Image: "worker.exe", Start: 20, Stop: 150, Exited: true},
	}}
	_, dd := buildETWTree(etwBuildInput{Result: res})
	if dd.Outlived != 1 || dd.OutlivedUnconfirmed != 0 {
		t.Fatalf("no loss: outlived=%d unconfirmed=%d, want an observed survivor", dd.Outlived, dd.OutlivedUnconfirmed)
	}
	for name, in := range map[string]etwBuildInput{
		"events lost":      {Result: res, EventsLost: 3},
		"buffers lost":     {Result: res, BuffersLost: 1},
		"callback dropped": {Result: res, CallbackDropped: 1},
	} {
		_, dd = buildETWTree(in)
		if dd.Outlived != 0 || dd.OutlivedUnconfirmed != 1 {
			t.Errorf("%s: outlived=%d unconfirmed=%d, want 0 observed and 1 unconfirmed", name, dd.Outlived, dd.OutlivedUnconfirmed)
		}
	}
}
