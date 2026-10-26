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
	"os/exec"
	"syscall"
)

// dieWithTheGroup makes c's child die with the thread that forks it (#15658).
//
// A child holds a copy of cilock's descriptor table, the fanotify group
// included, from the fork until its exec succeeds (FAN_CLOEXEC acts only
// there), and that exec opens its binary, a FAN_OPEN_PERM event only this
// process answers. Should cilock die in between, the child pins the group:
// fanotify_release never runs, nothing answers, and the child waits forever.
// With PR_SET_PDEATHSIG the kernel kills it instead, its table drops the
// group, and the release allows every open still waiting. Go sets the signal
// in the child before the exec and re-checks getppid after, so a parent that
// dies before the prctl still delivers it (syscall/exec_linux.go
// forkAndExecInChild1).
//
// The signal follows the forking THREAD (golang/go#27505). The build is
// forked on a thread enterBuildMountNS keeps locked to runCmd's goroutine
// for good, and runCmd reaps the build's root before it returns on every
// path after the fork, so that thread outlives the root. A panic in between
// ends the goroutine with the root alive, and the root is then killed: the
// run has failed and cannot be attested.
//
// It is set only while a group is open: with none there is nothing to pin,
// and an eBPF-only build keeps outliving cilock as it always has. It
// survives the exec, so a ptrace build, which PTRACE_O_EXITKILL already ties
// to the tracer, and a fanotify-gated build both die with cilock.
func dieWithTheGroup(c *exec.Cmd) {
	if c.SysProcAttr == nil {
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	c.SysProcAttr.Pdeathsig = syscall.SIGKILL
}
