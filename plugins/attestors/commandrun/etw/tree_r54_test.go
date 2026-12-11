// jade:ring local

package etw

import (
	"fmt"
	"strings"
	"testing"
)

// A build reads A; ETW delivers A's cleanup and close before A's create; a build server outside the
// tree opens B on the recycled file object address and passes the handle to the build, which writes
// to it. The write is B's: whatever order the records arrive in, A is never a write attempt, because
// a close and a create by a process outside the tree each end the earlier open of the address (review
// round 1 of the core). Variants: A's close lost altogether, the server known to the tree as a foreign
// process or never seen at all.
func TestTreeAForeignCreateAndAnEarlyCloseEndTheEarlierOpen(t *testing.T) {
	for _, v := range []struct {
		name          string
		close, cleanp bool // the close and the cleanup of A are delivered
		serverKnown   bool // the server's start is seen (a process outside the tree)
	}{
		{"cleanup and close, server known", true, true, true},
		{"cleanup and close, server unseen", true, true, false},
		{"close lost, server known", false, false, true},
		{"close lost, server unseen", false, false, false},
		{"cleanup only, server known", false, true, true},
	} {
		c := createIrp(100, 0x10, 0xa1, 100, `C:\a`)
		c.CreateOptions = 1 << 24 // FILE_OPEN: a read
		units := []dUnit{{"createA", []Event{c, opEnd(0xa1, 0, 101)}}}
		if v.cleanp {
			units = append(units, dUnit{"cleanupA", []Event{fileOp(KindFileCleanup, 100, 0x10, 120)}})
		}
		if v.close {
			units = append(units, dUnit{"closeA", []Event{fileOp(KindFileClose, 100, 0x10, 121)}})
		}
		srv := createIrp(200, 0x10, 0xb1, 130, `C:\b`)
		srv.CreateOptions = 2 << 24 // FILE_CREATE
		units = append(units,
			dUnit{"serverCreateB", []Event{srv, opEnd(0xb1, 0, 131)}},
			dUnit{"buildWritesB", []Event{fileOp(KindFileWrite, 100, 0x10, 140)}})
		orders, bad := 0, 0
		first := ""
		permutations(units, func(order []dUnit) {
			orders++
			tr := NewTree(Options{Window: 3 * sec, HeldCap: 100})
			tr.SetRoot(100)
			tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
			if v.serverKnown {
				tr.Ingest(start(200, 7, 6, "srv.exe", "srv", true)) // a parent outside the tree
			}
			names := make([]string, len(order))
			for i, u := range order {
				names[i] = u.name
				for _, e := range u.events {
					tr.Ingest(e)
				}
			}
			a, ok := openOf(find(t, tr.Finish(), 100), `C:\a`)
			if ok && (a.WriteAttempted || a.Wrote) {
				bad++
				if first == "" {
					first = fmt.Sprintf("[%s]: the build only read A, and A is signed as written: %+v", strings.Join(names, " "), a)
				}
			}
		})
		if bad > 0 {
			t.Errorf("%s: %d of %d orders attribute B's write to A: %s", v.name, bad, orders, first)
		}
	}
}
