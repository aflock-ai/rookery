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

package cli

import (
	"context"
	"errors"
)

// ServeOptions are `cilock -d`'s own flags (cilock-d.md §3.1).
type ServeOptions struct {
	// Listen is --listen, the loopback ip:port. Empty means the role's
	// default, which the serve role owns and validates.
	Listen string
	// User is --user: a developer's per-user daemon on the port Listen names.
	User bool
}

// errServeRoleNotBuilt is what bare `cilock -d` says until the D1 listener is
// wired: the signing service is not in this version (cilock-d.md §8.2, D0).
var errServeRoleNotBuilt = errors.New("the signing service is not in this version of cilock; nothing was started")

// ServeRole is the `cilock -d` serve role: the loopback MCP listener that
// answers status and identity (D1). It is the one function the listener lane
// fills in; RunDaemon has already refused every argument that is not one of
// ServeOptions, so this never sees a subcommand. It must run in the
// foreground and never fork (§3.1: Type=notify and launchd KeepAlive expect
// the process they started to be the server), and it does what §3.2's table
// says the skipped Cobra path would have done: keyguard, policy hardening,
// legacy aliases, and the CILOCK* environment refusal.
func ServeRole(_ context.Context, _ ServeOptions) error {
	return errServeRoleNotBuilt
}
