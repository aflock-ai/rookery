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
	"os"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

// ownerDaemonConfig is what the per-user daemon serves on its owner-only
// socket: the daemon's tools and relay, the CI tools, and the owner as the one
// registered caller. The system-service listener (daemonConfig alone) serves no
// CI tool. One function builds it, so the test that holds the wiring holds what
// serveOwner serves.
func ownerDaemonConfig(id *cilockd.Identity, platform, version, listener string, uid int) (cilockd.Config, error) {
	cfg, err := daemonConfig(id, platform, version)
	if err != nil {
		return cilockd.Config{}, err
	}
	cfg.Listener = listener
	cfg.CI = daemonCITools()
	cfg.Registry = cilockd.OwnerRegistry{UID: uint32(uid)} // #nosec G115 -- a uid is never negative
	return cfg, nil
}

// daemonCITools is the ci_run and ci_result surface. cilockd runs what the
// agent asks in its registered checkout and reads no gate: the agent reads the
// policy and Pushgate grades the push
// (docs/design/planned/cilockd-agent-led-gates.md). It has no runner yet, so
// ci_run answers ci-no-runner until one is wired.
func daemonCITools() *cilockd.CITools {
	t := cilockd.NewCITools(cilockd.RegisteredWorkspace{}, nil)
	t.Log = os.Stderr
	return t
}
