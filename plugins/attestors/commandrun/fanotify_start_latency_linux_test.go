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
// microseconds. The limit sits well under the old floor and well over what the
// arming costs.
func TestMaybeStartFanotifyDoesNotWaitAFixedInterval(t *testing.T) {
	hosttracing.SkipUnlessIsolated(t)
	t.Setenv(EnvVarFanotify, "auto")

	start := time.Now()
	s, out, err := maybeStartFanotify(t.TempDir(), nil, "", "")
	took := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if s == nil {
		t.Skipf("fanotify unavailable here: %s", out.Reason)
	}
	defer func() {
		s.stop()
		_ = s.leaveMountNS()
	}()
	if took > 40*time.Millisecond {
		t.Fatalf("starting the fanotify session took %v; the handler's readiness signal should make it take a few milliseconds", took)
	}
}
