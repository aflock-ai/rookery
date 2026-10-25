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

package fanotify

import (
	"math"
	"os/exec"
	"runtime"
	"runtime/debug"
	"sync"
)

var armedStartMu sync.Mutex

// startArmed starts cmd while a handler in this process holds a FAN_OPEN_PERM
// mark on the mount cmd's program lives on, with the collector off for the
// fork, as commandrun's startWithoutCollector does for the wrapped build
// (commandrun/fork_gc.go, #15542).
//
// Go forks with clone(CLONE_VFORK|CLONE_VM): the forking thread cannot be
// preempted until the child execs, and the child's execve opens the program
// and its loader, each a permission event only this process's handler can
// answer. A stop-the-world that starts in that window waits for the forking
// thread, which waits for the exec, which waits for the handler the
// stop-the-world froze, and the test binary stops for good, its -test.timeout
// alarm included. The kernel matrix hit it in TestHandler_ZeroDropUnderBurst
// under -test.shuffle=1792943134392490825 on ubuntu2404 6.8 (run 40208216021).
func startArmed(cmd *exec.Cmd) error {
	armedStartMu.Lock()
	defer armedStartMu.Unlock()
	prevLimit := debug.SetMemoryLimit(math.MaxInt64)
	prev := debug.SetGCPercent(-1)
	// Drains a heap-triggered cycle already on its way to the stop-the-world
	// and runs one of its own, so none is in flight when the fork begins.
	runtime.GC()
	defer func() {
		debug.SetGCPercent(prev)
		debug.SetMemoryLimit(prevLimit)
	}()
	return cmd.Start()
}

// runArmed is cmd.Run with the start done by startArmed.
func runArmed(cmd *exec.Cmd) error {
	if err := startArmed(cmd); err != nil {
		return err
	}
	return cmd.Wait()
}
