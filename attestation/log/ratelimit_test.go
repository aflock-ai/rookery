// jade:ring local

// Copyright 2026 The Witness Contributors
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

package log

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

type recLogger struct {
	SilentLogger
	mu    sync.Mutex
	lines []string
}

func (r *recLogger) Warn(args ...interface{}) {
	r.mu.Lock()
	r.lines = append(r.lines, fmt.Sprint(args...))
	r.mu.Unlock()
}

func (r *recLogger) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.lines...)
}

// fakeClock pins the limiter's clock for one test and restores it after.
func fakeClock(t *testing.T) *time.Time {
	t.Helper()
	at := time.Date(2026, 11, 24, 6, 0, 0, 0, time.UTC)
	prev := now
	now = func() time.Time { return at }
	ResetWarnEvery()
	t.Cleanup(func() { now = prev; ResetWarnEvery() })
	return &at
}

func record(t *testing.T) *recLogger {
	t.Helper()
	prev := GetLogger()
	r := &recLogger{}
	SetLogger(r)
	t.Cleanup(func() { SetLogger(prev) })
	return r
}

func TestWarnEvery_FirstCallEmitsThenSuppressesWithinInterval(t *testing.T) {
	fakeClock(t)
	r := record(t)
	for i := 0; i < 1000; i++ {
		WarnEvery(10*time.Minute, "noisy")
	}
	if got := r.got(); len(got) != 1 || got[0] != "noisy" {
		t.Fatalf("1000 calls inside the interval: want exactly [noisy], got %d lines %q", len(got), got)
	}
}

func TestWarnEvery_AfterIntervalEmitsWithSuppressedCount(t *testing.T) {
	at := fakeClock(t)
	r := record(t)
	for i := 0; i < 1000; i++ {
		WarnEvery(10*time.Minute, "noisy")
	}
	*at = at.Add(10*time.Minute - time.Nanosecond)
	WarnEvery(10*time.Minute, "noisy")
	if got := r.got(); len(got) != 1 {
		t.Fatalf("a call just inside the interval must stay suppressed, got %q", got)
	}
	*at = at.Add(time.Nanosecond)
	WarnEvery(10*time.Minute, "noisy")
	got := r.got()
	if len(got) != 2 {
		t.Fatalf("the first call after the interval must emit, got %q", got)
	}
	if got[1] != "noisy (suppressed=1000)" {
		t.Fatalf("second line must keep the message and carry suppressed=1000 (999 + the one just inside), got %q", got[1])
	}
	// The count resets after it is reported.
	WarnEvery(10*time.Minute, "noisy")
	*at = at.Add(10 * time.Minute)
	WarnEvery(10*time.Minute, "noisy")
	if got := r.got(); len(got) != 3 || got[2] != "noisy (suppressed=1)" {
		t.Fatalf("third line must report only the repeats since the second, got %q", got)
	}
}

func TestWarnEvery_DistinctMessagesDoNotSuppressEachOther(t *testing.T) {
	fakeClock(t)
	r := record(t)
	for i := 0; i < 10; i++ {
		WarnEvery(10*time.Minute, "a")
		WarnEvery(10*time.Minute, "b")
	}
	if got := r.got(); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("want one line per distinct message, got %q", got)
	}
}

func TestWarnEvery_NoSuppressedSuffixWhenNothingWasSuppressed(t *testing.T) {
	at := fakeClock(t)
	r := record(t)
	WarnEvery(10*time.Minute, "quiet")
	*at = at.Add(time.Hour)
	WarnEvery(10*time.Minute, "quiet")
	if got := r.got(); len(got) != 2 || got[1] != "quiet" {
		t.Fatalf("a repeat with nothing suppressed must be the bare message, got %q", got)
	}
}

func TestWarnEvery_ConcurrentCallersEmitOnce(t *testing.T) {
	fakeClock(t)
	r := record(t)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				WarnEvery(10*time.Minute, "race")
			}
		}()
	}
	wg.Wait()
	if got := r.got(); len(got) != 1 {
		t.Fatalf("1600 concurrent calls inside the interval must emit once, got %d", len(got))
	}
}

func TestResetWarnEvery_FirstCallEmitsAgain(t *testing.T) {
	fakeClock(t)
	r := record(t)
	WarnEvery(10*time.Minute, "again")
	WarnEvery(10*time.Minute, "again")
	ResetWarnEvery()
	WarnEvery(10*time.Minute, "again")
	if got := r.got(); len(got) != 2 || got[1] != "again" {
		t.Fatalf("after a reset the next call is a first call, got %q", got)
	}
}
