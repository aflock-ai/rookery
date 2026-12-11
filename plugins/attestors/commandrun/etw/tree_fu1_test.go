// jade:ring local

package etw

import (
	"fmt"
	"strings"
	"testing"
)

// A create dropped at the open cap still rides its IRP: it retires the request before it, so a failed open
// whose completion came on another thread is never confirmed by the success that answers the create after it
// (issue 25634, item 1). Every order of the four units.
func TestTreeACreateDroppedAtTheOpenCapStillRetiresThePrecedingRequest(t *testing.T) {
	a := createIrp(100, 0x10, 0xa1, 100, `C:\a`)
	a.TID = 1
	a.CreateOptions = 1 << 24
	b := createIrp(100, 0x11, 0xa1, 110, `C:\b`) // the same IRP again: past the cap of one open, dropped
	b.TID = 1
	b.CreateOptions = 1 << 24
	units := []dUnit{
		{"createA", []Event{a}},
		{"failA", []Event{endOn(0xa1, 2, 0xc0000022, 101)}}, // A failed, and said so on another thread
		{"createB", []Event{b}},
		{"endB", []Event{endOn(0xa1, 1, 0, 111)}}, // B's success
	}
	orders, bad := 0, 0
	first := ""
	permutations(units, func(order []dUnit) {
		orders++
		tr := NewTree(Options{Window: 3 * sec, HeldCap: 100, MaxRecs: 1})
		tr.SetRoot(100)
		tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
		names := make([]string, len(order))
		for i, u := range order {
			names[i] = u.name
			for _, e := range u.events {
				tr.Ingest(e)
			}
		}
		if o, ok := openOf(find(t, tr.Finish(), 100), `C:\a`); ok && o.Confirmed {
			bad++
			if first == "" {
				first = fmt.Sprintf("[%s]: the failed open is confirmed: %+v", strings.Join(names, " "), o)
			}
		}
	})
	if bad > 0 {
		t.Errorf("%d of %d orders confirm an open that failed: %s", bad, orders, first)
	}
}
