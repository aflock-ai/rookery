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

package commandrun

import (
	"context"
	"os/exec"
)

// The hooks runCmd calls around the command's construction and start. Every backend uses these
// until the Windows ETW backend brings its own (tracing_windows.go, slice 8b of the plan in
// docs/design/planned/cilock-windows-etw-tracer.md); this file is then built everywhere but Windows.

// abortTracingSetup is the Windows backend's release of a session whose
// command never started; the other backends hold nothing before Start that
// the start-error path does not already release.
func (r *CommandRun) abortTracingSetup(*exec.Cmd) {}

// traceWorkdir is the working directory runCmd uses: resolvedWorkdir everywhere
// but a Windows build that runs as LocalService.
func (r *CommandRun) traceWorkdir(raw string) (string, error) { return resolvedWorkdir(raw), nil }

// newCommand builds the command runCmd starts; only the Windows backend resolves it itself.
func (r *CommandRun) newCommand(ctx context.Context, name string, args []string, _ string) (*exec.Cmd, error) {
	return exec.CommandContext(ctx, name, args...), nil //nolint:gosec // G204: command is user-specified by design
}

// startUnderBuildIdentity starts the command; only the Windows backend runs the
// start under another identity.
func (r *CommandRun) startUnderBuildIdentity(_ *exec.Cmd, start func() error) error { return start() }
