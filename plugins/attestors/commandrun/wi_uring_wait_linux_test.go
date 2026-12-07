// jade:ring local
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

//go:build linux

package commandrun

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// io_uring_enter returns the submitted count, not an error, when its wait is
// cut short after a successful submit, so the CQ can still be empty when it
// returns (#24627, kernel 6.8). The wait must enter again, submitting nothing.
func TestWIUringSubmitAndWait_WaitsAgainWhenEnterReturnsBeforeTheCompletion(t *testing.T) {
	for _, tc := range []struct {
		name  string
		first unix.Errno
	}{
		{"submitted, wait cut short", 0},
		{"interrupted before the submit", unix.EINTR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []uintptr
			done := false
			enter := func(toSubmit uintptr) unix.Errno {
				calls = append(calls, toSubmit)
				if len(calls) == 1 {
					return tc.first
				}
				done = true
				return 0
			}
			if err := wiUringSubmitAndWait(enter, func() bool { return done }, time.Now().Add(time.Second)); err != nil {
				t.Fatalf("wiUringSubmitAndWait: %v", err)
			}
			want := uintptr(0)
			if tc.first == unix.EINTR {
				want = 1 // nothing was submitted, so submit again
			}
			if len(calls) != 2 || calls[0] != 1 || calls[1] != want {
				t.Fatalf("enter calls (to_submit) = %v, want [1 %d]", calls, want)
			}
		})
	}
}

func TestWIUringSubmitAndWait_RefusesAnErrorAndGivesUpAtTheDeadline(t *testing.T) {
	err := wiUringSubmitAndWait(func(uintptr) unix.Errno { return unix.EBADF }, func() bool { return false }, time.Now().Add(time.Second))
	if !errors.Is(err, unix.EBADF) {
		t.Fatalf("an EBADF enter: err %v, want EBADF", err)
	}
	n := 0
	err = wiUringSubmitAndWait(func(uintptr) unix.Errno { n++; return 0 }, func() bool { return false }, time.Now().Add(-time.Second))
	if err == nil || n != 1 {
		t.Fatalf("a completion that never lands by the deadline: err %v after %d enters, want an error after one", err, n)
	}
}
