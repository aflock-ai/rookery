// jade:ring local

package commandrun

import (
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/etw"
)

// Loss that only the session's final counters report arrives after the tree has settled its opens: the
// builder then does not sign them as confirmed (issue 25634, item 2). A tree that already knew of the loss
// when it settled is left as it settled it.
func TestBuildETWTreeDemotesWhatWasSettledBeforeTheFinalCountersReportedALoss(t *testing.T) {
	mk := func(known bool) etw.Result {
		return etw.Result{Procs: []etw.Proc{{PID: 10, ParentPID: 1, Root: true, Seq: 1, Image: `C:\w\cmd.exe`, Start: 100, Opens: []etw.Open{
			{Path: `C:\w\in.txt`, Read: true, ConfirmedRead: true, Confirmed: true, Count: 1},
			{Path: `C:\w\out.txt`, Wrote: true, Confirmed: true, Count: 1},
		}}}, Stats: etw.Stats{Processes: 1, LossKnown: known}}
	}
	_, dd := buildETWTree(etwBuildInput{Result: mk(false)})
	if dd.Opens != 2 || dd.ReadsUnhashed != 1 || dd.WritesObserved != 1 {
		t.Fatalf("no loss: opens %d reads %d writes %d, want 2, 1 and 1", dd.Opens, dd.ReadsUnhashed, dd.WritesObserved)
	}
	_, dd = buildETWTree(etwBuildInput{Result: mk(false), EventsLost: 2})
	if dd.Opens != 0 || dd.ReadsUnhashed != 0 || dd.WritesObserved != 0 {
		t.Errorf("a loss only the final counters report: opens %d reads %d writes %d signed as confirmed, want 0", dd.Opens, dd.ReadsUnhashed, dd.WritesObserved)
	}
	// Both opens are demoted, and the write among them is an unconfirmed write: each count is held on its own,
	// so losing either fails (review 19, issue 25634 item 10).
	if dd.OrphanFileOps != 2 || dd.WritesUnconfirmed != 1 {
		t.Errorf("demoted: orphan file ops %d, unconfirmed writes %d, want 2 and 1", dd.OrphanFileOps, dd.WritesUnconfirmed)
	}
	_, dd = buildETWTree(etwBuildInput{Result: mk(true), EventsLost: 2})
	if dd.Opens != 2 {
		t.Errorf("a tree that knew of the loss when it settled is left as it settled: opens %d, want 2", dd.Opens)
	}
}

// Withholding an unproven descendant counts its pid among the unlinked pids, so the coverage message does
// not report unlinked events from zero pids (issue 25634, item 5).
func TestBuildETWTreeCountsTheWithheldPidsAmongTheUnlinkedPids(t *testing.T) {
	_, dd := buildETWTree(etwBuildInput{Result: etwAncestryFixture(), EventsLost: 1})
	if dd.Unlinked != 3 || dd.UnlinkedPIDs != 3 {
		t.Errorf("unlinked %d from %d pids, want 3 from 3", dd.Unlinked, dd.UnlinkedPIDs)
	}
}

// A withheld descendant whose pid the tree already counted unlinked is one pid, not two: the signed count is
// the union of the two sets (review 15, issue 25634 item 6).
func TestBuildETWTreeCountsAPidBothWithheldAndUnlinkedOnce(t *testing.T) {
	r := etwAncestryFixture() // withholds pids 12, 14 and 15 after a loss
	r.Stats.UnlinkedEvents, r.Stats.UnlinkedPIDs = 2, 2
	r.UnlinkedPIDSet = []uint32{12, 20} // 12 is also withheld
	_, dd := buildETWTree(etwBuildInput{Result: r, EventsLost: 1})
	if dd.Unlinked != 5 || dd.UnlinkedPIDs != 4 {
		t.Errorf("unlinked %d from %d pids, want 5 from 4 (pids 12, 14, 15 and 20)", dd.Unlinked, dd.UnlinkedPIDs)
	}
}
