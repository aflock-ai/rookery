// jade:ring local

package etw

import (
	"math"
	"testing"
)

func TestQPCTicksIsMonotonicAndExact(t *testing.T) {
	for _, tc := range []struct {
		count int64
		freq  uint64
		want  uint64
	}{
		{0, 10_000_000, 0},
		{10_000_000, 10_000_000, 10_000_000}, // a 10 MHz counter is already 100 ns ticks
		{3_000_000_000, 3_000_000_000, 10_000_000},
		{1, 3_000_000_000, 0},
		{3_000, 3_000_000_000, 10},
		{-5, 10_000_000, 0},
		{100, 0, 0},
	} {
		if got := QPCTicks(tc.count, tc.freq); got != tc.want {
			t.Errorf("QPCTicks(%d, %d) = %d, want %d", tc.count, tc.freq, got, tc.want)
		}
	}
	// ten years at a 3 GHz counter: the product with 10^7 overflows 64 bits, the result must not
	count := int64(3_000_000_000) * 86400 * 365 * 10
	want := uint64(86400) * 365 * 10 * 10_000_000
	if got := QPCTicks(count, 3_000_000_000); got != want {
		t.Errorf("a ten year count: %d, want %d", got, want)
	}
	if got := QPCTicks(math.MaxInt64, 1); got != math.MaxUint64 {
		t.Errorf("a count that cannot fit saturates: %d", got)
	}
	var last uint64
	for c := int64(0); c < 5_000_000_000; c += 123_456_789 {
		got := QPCTicks(c, 2_648_437)
		if got < last {
			t.Fatalf("not monotonic at %d: %d < %d", c, got, last)
		}
		last = got
	}
}

// A wall clock that steps backward cannot reorder two events: the tick count is the counter's, and
// the anchor only shifts the display (review round 54).
func TestAnchorShiftsDisplayAndNeverReorders(t *testing.T) {
	a := Anchor{Ticks: 1_000, Filetime: 133_000_000_000_000_000}
	if got := a.FiletimeOf(1_000); got != a.Filetime {
		t.Errorf("the anchor's own tick: %d", got)
	}
	if a.FiletimeOf(2_000) != a.Filetime+1_000 || a.FiletimeOf(400) != a.Filetime-600 {
		t.Error("ticks before and after the anchor are offsets from it")
	}
	if got := (Anchor{Ticks: 50, Filetime: 10}).FiletimeOf(0); got != 0 {
		t.Errorf("a time before the epoch is 0: %d", got)
	}
	// the child's stop is before the root's in ticks whatever the wall clock did between them
	child, root := uint64(5_000), uint64(9_000)
	if a.FiletimeOf(child) >= a.FiletimeOf(root) {
		t.Error("display order must follow tick order")
	}
}
