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
	"testing"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/internal/hosttracing"
)

// maybeStartFanotify waited a fixed 50 ms after launching the handler, on
// every traced run, to give its goroutine time to reach the first poll. It
// now waits for the handler to say it is about to poll, which takes
// microseconds. The old wait was a floor under every start, so the fastest of
// several starts sitting well under it shows the wait is gone, and one start
// delayed by a busy host cannot fail the test. (That the readiness signal
// itself fires is pinned directly by fanotify_started_linux_test.go.)
func TestMaybeStartFanotifyDoesNotWaitAFixedInterval(t *testing.T) {
	hosttracing.SkipUnlessIsolated(t)
	t.Setenv(EnvVarFanotify, "auto")

	const starts = 5
	fastest := time.Duration(1<<63 - 1)
	for range starts {
		start := time.Now()
		s, out, err := maybeStartFanotify(t.TempDir(), nil, "", "")
		took := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		if s == nil {
			t.Skipf("fanotify unavailable here: %s", out.Reason)
		}
		s.stop()
		_ = s.leaveMountNS()
		fastest = min(fastest, took)
	}
	if fastest > 40*time.Millisecond {
		t.Fatalf("the fastest of %d fanotify session starts took %v; the handler's readiness signal should make a start take a few milliseconds, where the old fixed wait took at least 50", starts, fastest)
	}
}
