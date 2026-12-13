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
	"os"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/cigate"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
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
	cfg.CI = daemonCITools(platform)
	cfg.Registry = cilockd.OwnerRegistry{UID: uint32(uid)} // #nosec G115 -- a uid is never negative
	return cfg, nil
}

// daemonCITools is the ci_steps, ci_run and ci_result surface: the gate comes
// from Pushgate's assignment and the platform's signed policy, read with the
// enrolled agent's own tokens (docs/design/planned/cilockd-mcp-ci.md D24). It
// has no runner yet, so ci_run answers ci-no-runner until one is wired.
func daemonCITools(platform string) *cilockd.CITools {
	canon, err := mcptools.CanonicalPlatformURL(platform)
	if err != nil {
		return nil // a platform the daemon cannot canonicalise serves no CI; daemonConfig has already refused it
	}
	src := &cigate.Source{Platform: canon,
		Bearer: func(context.Context) (string, error) { return enrolledAgentBearer(platform) },
		MCPBearer: func(ctx context.Context) (string, error) {
			cred, err := auth.ResolveAgentCredential(platform)
			if err != nil || cred == nil {
				return "", errNoAgent
			}
			return mcpBearerForAgent(ctx, platform, canon+"/mcp", cred)
		},
		Hosted: &cilockd.Relay{Endpoint: canon + "/mcp", Platform: canon}}
	t := cilockd.NewCITools(src, nil)
	t.Log = os.Stderr
	return t
}
