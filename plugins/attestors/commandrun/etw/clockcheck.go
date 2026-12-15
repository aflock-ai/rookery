// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package etw

// clockWindow is how far from the session's start, on the counter, the first event may be: ten
// minutes of 100 ns ticks. The first events of a session are its own enable and rundown records, a
// moment after it started.
const clockWindow = 10 * 60 * 10_000_000

// ClockPlausible says whether the first event's tick count is near the session's start on the
// performance counter. When the session's timestamps are not the counter's (a FILETIME where a count
// was expected: found on a real host, review round 54), the two are decades apart, and the run must
// not be attested with times that mean something else.
func ClockPlausible(ticks, anchorTicks uint64) bool {
	d := ticks - anchorTicks
	if anchorTicks > ticks {
		d = anchorTicks - ticks
	}
	return d <= clockWindow
}
