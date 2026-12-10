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
	"fmt"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/spf13/cobra"
)

// policySession is the resolved platform + credential a policy publish/bind
// command operates against. It is built by resolvePolicySession so both
// `cilock policy push` and `cilock policy bind` share one resolution path
// (platform default → token-bearing session → working tenant).
type policySession struct {
	platformURL string
	cred        *auth.Credential
	// ciJob: the bearer is a GitLab CI job's own ID token
	// (gitLabJobVerifySession), not a saved login.
	ciJob bool
}

// resolvePolicySession resolves the target platform (explicit flag, else the
// logged-in platform, else the compiled default), then requires a token-bearing
// session with a working tenant. The tenant is required because every policy
// create input (definition/release/binding) carries a mandatory tenantID.
func resolvePolicySession(platformURLFlag string) (*policySession, error) {
	platformURL := resolvePolicyPlatformURL(platformURLFlag)
	cred, err := auth.Lookup(platformURL)
	if err != nil {
		return nil, fmt.Errorf("read session: %w", err)
	}
	if cred == nil || cred.Token == "" {
		// An enrolled agent was told to run `cilock login`, the human's login
		// (onbsim, 2026-09-25). Say whose step this is instead.
		if enrolledAgentPresent(platformURL) {
			return nil, fmt.Errorf("this needs a human's `cilock login` session on %s, and the enrolled agent cannot open one: agents sign attestations, humans hold policy sessions. Hand this step to your human", auth.NormalizeURL(platformURL))
		}
		return nil, fmt.Errorf("not logged in to %s: run `cilock login` first", auth.NormalizeURL(platformURL))
	}
	if cred.TenantID == "" {
		return nil, fmt.Errorf("no working tenant on this session — run `cilock login` (or `cilock use`) to select a tenant")
	}
	return &policySession{platformURL: platformURL, cred: cred}, nil
}

// resolvePolicyPlatformURL is the target platform: the explicit flag, else
// the logged-in platform, else the compiled default.
func resolvePolicyPlatformURL(platformURLFlag string) string {
	if platformURLFlag != "" {
		return platformURLFlag
	}
	if active := auth.ActivePlatformURL(); active != "" {
		return active
	}
	return config.DefaultPlatformURL
}

// enrolledAgentPresent reports whether an active or pending enrolled agent is
// stored for this platform. A store that cannot be read counts as absent: this
// only chooses the wording of an error that is returned either way.
func enrolledAgentPresent(platformURL string) bool {
	agent, _ := storedAgent(platformURL)
	return agent != nil
}

// storedAgent is the active enrolled agent for this platform, else the pending
// one (pending reports true: delivered, not yet redeemed, so it signs nothing
// until a `cilock run` exchanges it), else nil. Only its non-secret
// identifiers may be displayed.
func storedAgent(platformURL string) (agent *auth.AgentCredential, pending bool) {
	if active, err := auth.LookupAgent(platformURL); err == nil && active != nil {
		return active, false
	}
	if p, err := auth.LookupPendingAgent(platformURL); err == nil && p != nil {
		return p, true
	}
	return nil, false
}

// policyClient builds the GraphQL policy client for this session, resolving the
// platform's advertised GraphQL endpoint (discovery → ${platform}/query).
func (s *policySession) policyClient() *options.PolicyClient {
	return &options.PolicyClient{GraphQLURL: resolveGraphQLURL(s.platformURL), Token: s.cred.Token, PlatformURL: s.platformURL}
}

// platformFlag is the --platform-url a printed command carries, so a person
// following a hint acts on the platform this command talked to rather than
// the default one. Empty when the platform is unknown.
func platformFlag(platformURL string) string {
	if platformURL == "" {
		return ""
	}
	return " --platform-url " + shellQuote(platformURL)
}

// resolveArchivistaURL resolves the Archivista upload endpoint: the
// discovery-advertised URL when available, else derived from the platform URL.
// A discovery URL whose origin (scheme+host) differs from the platform is
// withheld (#5987): the session bearer / uploaded bundles are scoped to the
// platform origin and must never be sent to a host an untrusted discovery
// document points elsewhere.
func resolveArchivistaURL(platformURL string) string {
	if d, err := config.Discover(platformURL); err == nil && d.ArchivistaURL != "" {
		if config.SameOrigin(d.ArchivistaURL, platformURL) {
			return d.ArchivistaURL
		}
	}
	return config.Derive(platformURL).Archivista
}

// cmdContext returns the command's context, defaulting to context.Background
// when cobra was invoked without one (e.g. in unit tests).
func cmdContext(cmd *cobra.Command) context.Context {
	if ctx := cmd.Context(); ctx != nil {
		return ctx
	}
	return context.Background()
}
