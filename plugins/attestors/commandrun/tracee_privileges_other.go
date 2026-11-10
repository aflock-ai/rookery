// Copyright 2026 TestifySec, Inc.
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

//go:build !linux

package commandrun

import "os/exec"

// dropTracedPrivileges is a no-op off Linux, as applyTraceePrivilegeDrop is
// there: capability sets and no_new_privs are Linux mechanisms, and
// _meta.host.tracee stays absent, which a policy reads as inherited.
func (r *CommandRun) dropTracedPrivileges(*exec.Cmd) error { return nil }

// recordTraceeExec is a no-op off Linux: there is no tracee record to add to.
func (r *CommandRun) recordTraceeExec(int) {}
