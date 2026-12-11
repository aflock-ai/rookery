// jade:ring nightly

package etw

import "testing"

func TestTreeAttributionDoesNotDependOnDeliveryOrderSevenUnits(t *testing.T) {
	if testing.Short() {
		t.Skip("nightly")
	}
	checkDeliveryOrders(t, 7, Options{})
}

// Every bound in the tree is a dimension the model above must reach: a cap of 1024 or 8 is never met
// by a history of seven units, which is how an unannounced drop at a bound went unseen until a
// review found it. Each cap is run at 1 and 2 over the same space. At a bound the signed result may
// differ with the order (what is dropped depends on what arrived first), but only by a declared
// loss: no over-report, and no write missing without a counted loss.
func TestTreeAttributionAtEveryBound(t *testing.T) {
	if testing.Short() {
		t.Skip("nightly")
	}
	for _, c := range []struct {
		name  string
		opt   Options
		units int // 0: 6. Evicting an open that is still live needs three lives and a write in the third: seven units.
	}{
		{name: "op log 1", opt: Options{OpLogMax: 1}}, {name: "op log 2", opt: Options{OpLogMax: 2}},
		{name: "remembered opens 1", opt: Options{FoRecsMax: 1}, units: 7}, {name: "remembered opens 2", opt: Options{FoRecsMax: 2}, units: 7},
		{name: "held events 1", opt: Options{HeldCap: 1}}, {name: "held events 2", opt: Options{HeldCap: 2}},
		{name: "opens 1", opt: Options{MaxRecs: 1}}, {name: "opens 2", opt: Options{MaxRecs: 2}}, {name: "opens 3", opt: Options{MaxRecs: 3}},
		{name: "request group 1", opt: Options{MaxGroup: 1}}, {name: "request group 2", opt: Options{MaxGroup: 2}},
		{name: "ring 2", opt: Options{RecentEnds: 2}}, {name: "ring 4", opt: Options{RecentEnds: 4}},
	} {
		units := c.units
		if units == 0 {
			units = 6
		}
		t.Run(c.name, func(t *testing.T) { checkDeliveryOrders(t, units, c.opt) })
	}
}

// The same property over histories of up to eight delivery units (40,320 orders each).
func TestTreeAttributionDoesNotDependOnDeliveryOrderEightUnits(t *testing.T) {
	if testing.Short() {
		t.Skip("nightly: 13 million delivery orders")
	}
	checkDeliveryOrders(t, 8, Options{})
}

// The open cap is reached only by a fourth open: at three, histories of six units hold at most three
// (each is a create and a close), so the case above never evicts. Four lives is eight units; the
// eviction counter must rise, and only a declared loss may differ (review round 3 of the core).
func TestTreeAttributionBeyondTheOpenCap(t *testing.T) {
	if testing.Short() {
		t.Skip("nightly")
	}
	tr := NewTree(Options{Window: 3 * sec, HeldCap: 100, MaxRecs: 3})
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
	for i := 0; i < 4; i++ {
		base := uint64(100 + 30*i)
		c := createIrp(100, 0x10, uint64(0xa0+i), base, `C:\p`+string(rune('0'+i)))
		c.CreateOptions = 1 << 24
		tr.Ingest(c)
		tr.Ingest(opEnd(uint64(0xa0+i), 0, base+1))
		tr.Ingest(fileOp(KindFileClose, 100, 0x10, base+15))
	}
	if got := tr.Finish().Stats.HeldEvicted; got == 0 {
		t.Fatal("a fourth open past a cap of three did not count an eviction")
	}
	checkOrdersOf(t, 8, Options{MaxRecs: 3}, func(h dHistory) bool { return len(h.lives) == 4 })
}
