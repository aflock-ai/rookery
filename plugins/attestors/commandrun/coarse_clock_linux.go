// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

//go:build linux

package commandrun

import (
	"time"

	"golang.org/x/sys/unix"
)

// coarseNow reads CLOCK_REALTIME_COARSE, the clock a filesystem stamps mtimes
// from before Linux 6.13 (and still for a file nobody has queried since, after
// it). It lags the fine clock by up to a tick, so a file the command writes a
// moment after time.Now can carry an mtime before it. A coarse reading taken
// before the command starts is not later than any stamp made after, from
// either clock. A failed read returns the zero Time, and the caller falls
// back to the fine reading.
func coarseNow() time.Time {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_REALTIME_COARSE, &ts); err != nil {
		return time.Time{}
	}
	return time.Unix(ts.Unix())
}
