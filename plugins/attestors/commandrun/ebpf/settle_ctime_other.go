// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build !linux && !darwin

package ebpf

import (
	"os"
	"time"
)

// changeTime has no portable source here. On Windows the change time comes
// from FileBasicInfo through a handle (design lane P1b); until then there is
// nothing to settle against and SettleForRead returns at once.
func changeTime(os.FileInfo) (time.Time, bool) {
	return time.Time{}, false
}

// stampClockNow is the clock SettleForRead ages a file by. Only Linux reads
// the kernel's coarse clock (settle_ctime_linux.go); elsewhere it is the wall
// clock, as it always was.
func stampClockNow() time.Time { return time.Now() }

// stampClockSleep is the settle's wait; the wall clock needs no tick floor.
func stampClockSleep(d time.Duration) { time.Sleep(d) }
