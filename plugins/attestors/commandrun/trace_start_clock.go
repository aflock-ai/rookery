// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package commandrun

import "time"

// clockStepThreshold is how far the wall clock must fall behind the monotonic
// clock over a run before the run reports a step. Both clocks are slewed
// together by NTP and chrony, so only a step moves them apart; the threshold
// only has to clear the few microseconds between two readings.
const clockStepThreshold = 10 * time.Millisecond

// clockSteppedBack reports how far the wall clock fell behind the monotonic
// clock over an interval both measured, or 0 when it did not fall behind by
// more than clockStepThreshold. Only the backward direction matters: a file
// is judged a product by an mtime not before the start, and a wall clock that
// stepped back puts the mtimes of files written after the step before it. A
// forward step makes later files look newer, which is harmless.
func clockSteppedBack(wallElapsed, monoElapsed time.Duration) time.Duration {
	if d := monoElapsed - wallElapsed; d > clockStepThreshold {
		return d
	}
	return 0
}

// clockSteppedSince is clockSteppedBack for two readings of time.Now. A Time
// from time.Now carries both clocks: Sub uses the monotonic one when both
// have it, and Round(0) strips it to leave the wall reading. A start without
// a monotonic reading compares wall with wall and reports nothing.
func clockSteppedSince(start, now time.Time) time.Duration {
	return clockSteppedBack(now.Round(0).Sub(start.Round(0)), now.Sub(start))
}
