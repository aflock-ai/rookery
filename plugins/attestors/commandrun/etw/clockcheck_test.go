// jade:ring local

package etw

import "testing"

func TestClockPlausibleSeesAFiletimeWhereACountIsExpected(t *testing.T) {
	anchor := uint64(1_000_000_000_000) // a counter of a machine up for a day and a half at 100 ns ticks
	for _, tc := range []struct {
		name  string
		ticks uint64
		want  bool
	}{
		{"the anchor itself", anchor, true},
		{"a second after", anchor + 10_000_000, true},
		{"a second before (rundown records)", anchor - 10_000_000, true},
		{"nine minutes after", anchor + 9*60*10_000_000, true},
		{"an hour after", anchor + 60*60*10_000_000, false},
		{"a FILETIME of 2026 (the converted timestamp of an unflagged consumer)", 134_413_756_733_060_920, false},
		{"zero", 0, false},
	} {
		if got := ClockPlausible(tc.ticks, anchor); got != tc.want {
			t.Errorf("%s: ClockPlausible(%d, %d) = %v, want %v", tc.name, tc.ticks, anchor, got, tc.want)
		}
	}
}
