// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package etw

import "math/bits"

// The session stamps its events with the performance counter (ClientContext 1), not the system
// clock: a VM's clock can step backward, and a child that exited before its parent would then read
// as exiting after it, a survivor the build never had (review round 54). The counter is monotonic.
// Every time in the tree is a count of 100 ns ticks of it; QPCTicks makes them, and an Anchor turns
// a tick back into a wall-clock time for display only.

// QPCTicks converts a performance-counter count to 100 ns ticks at the counter's frequency in hertz,
// without overflowing for any count a machine reaches. A count that is not positive, or a frequency
// of zero, is tick 0; a result that would not fit saturates.
func QPCTicks(count int64, freq uint64) uint64 {
	if count <= 0 || freq == 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(count), 10_000_000)
	if hi >= freq {
		return ^uint64(0)
	}
	q, _ := bits.Div64(hi, lo, freq)
	return q
}

// An Anchor is one instant read on both clocks when the session started: the tick count of the
// counter, and the system time in FILETIME ticks.
type Anchor struct{ Ticks, Filetime uint64 }

// FiletimeOf is the wall-clock FILETIME of a tick, as the session's start placed it. It is for
// display: no comparison of two processes' times goes through it.
func (a Anchor) FiletimeOf(ticks uint64) uint64 {
	if ticks >= a.Ticks {
		return a.Filetime + (ticks - a.Ticks)
	}
	d := a.Ticks - ticks
	if d > a.Filetime {
		return 0
	}
	return a.Filetime - d
}
