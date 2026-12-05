// Copyright 2025 The Aflock Authors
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

// Package telemetry sends best-effort cilock CLI usage telemetry to the
// cross-property analytics hub (analytics.testifysec.com/cli/t), so CLI usage
// can be stitched to the same user's cilock.dev / testifysec.com web activity.
//
// HOSTED PLATFORM ONLY: an event is sent only for a command bound to the hosted
// platform (isHostedPlatform: exactly https://platform.testifysec.com). A command
// bound to a self-hosted platform, staging or any other --platform-url sends
// nothing and makes no network call, because the bearer and identity it holds
// belong to that platform (#24899). A build can also switch telemetry off
// entirely (disabledAtBuild); the appliance's cilock does.
//
// IDENTITY / AUTH GATE: telemetry is sent ONLY when the user holds a usable
// platform session BEARER — a non-expired credential with a non-empty Token (see
// internal/auth). An offline / unauthenticated cilock sends nothing. The platform
// session JWT is the bearer (the hub verifies it platform-side; we never send the
// user's GitHub token). The cross-property join key is the authenticated user's
// Email.
//
// An ENROLLED AGENT for the platform sends nothing either: the agent outranks
// the human session, so the human's bearer must not speak for it, and no
// agent token belongs on an endpoint that does not verify it. See
// agentMayBeInEffect.
//
// AMBIENT GitHub Actions OIDC (keyless CI) is a deliberate exception: cilock IS
// interacting with a platform, but `cilock login` in CI stores only a workflow-
// identity marker with no bearer, and the only platform-acceptable credential is
// the raw GHA OIDC token — whose claims embed repo/org/ref/sha, the very
// identifiers this package never transmits. So the ambient path sends NOTHING
// today (it does not weaken the redaction invariant). See the Report no-bearer
// branch for the full blocker analysis and the seam where a future telemetry-
// scoped bearer would be wired.
//
// USAGE METADATA ONLY: command verb, os/arch, version, CI flags, outcome. It
// NEVER transmits artifact/file digests, paths, repo/org names, signer subjects,
// secrets, tokens (other than the user's own platform bearer), or attestation
// contents. Opt out with CILOCK_NO_TELEMETRY=1 or DO_NOT_TRACK=1.
package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
)

// endpoint is the cross-property analytics hub URL. It is a var rather than a
// const purely so tests can redirect it to a local httptest server; production
// builds never reassign it.
//
// IT STAYS ON THE HUB, ON PURPOSE. The obvious next move is to repoint this at
// salespot's /ingest/cli so CLI usage lands in the CRM directly instead of being
// drained back out of the hub's Cloudflare D1. That edge exists and is CLOSED:
// salespot cannot authenticate a caller here, because judge-api publishes no
// JWKS and no introspection endpoint for the platform session token this package
// sends, so any string satisfies a bearer check there and the resulting usage
// number is one an anonymous stranger can both inflate and, once a cap is hit,
// switch off. Repointing at it would silently drop the telemetry of every binary
// built afterwards while the hub kept answering for older ones.
//
// Move this the same day salespot's edge gains verifiable origin authentication
// — see salespot/crm-api/internal/cliusage/ingest.go for what has to land, and
// note the cheapest shape is routing through judge-api, which already verifies
// this exact token.
var endpoint = "https://analytics.testifysec.com/cli/t"

// transport is nil in every build, so the client uses net/http's default;
// tests replace it to see what would be sent.
var transport http.RoundTripper

// disabledAtBuild switches telemetry off for a whole build when a release
// recipe stamps any value into it:
//
//	-X github.com/aflock-ai/rookery/cilock/internal/telemetry.disabledAtBuild=1
//
// The appliance's cilock is built this way (deploy/distserver/seed-appliance.sh,
// CILOCK_LDFLAGS), so the binary a self-hosted platform serves sends nothing
// even when someone points it at the hosted platform. Any non-empty value
// disables: a recipe that meant "off" must never be read as "on".
var disabledAtBuild = ""

// hostedPlatformHost is the one platform whose sessions the hub may receive.
// It is a constant, not config.DefaultPlatformURL: an enterprise build
// overrides that default by ldflags to its own platform, and that platform's
// credential must stay there.
const hostedPlatformHost = "platform.testifysec.com"

// isHostedPlatform reports whether raw is exactly the hosted platform's
// origin: https, that host, port 443 or none, and nothing else in the URL.
// It is the one guard on what Report may send (#24899). Report holds the
// session token, tenant and email of whichever platform the command bound to;
// for a self-hosted platform those belong to the customer and the hub has no
// claim on them. Anything that does not parse, or parses into something this
// does not expect (userinfo, a path, a query, a fragment, another port, a
// trailing dot, another scheme), is not the hosted platform.
func isHostedPlatform(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil {
		return false
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	if port := u.Port(); port != "" && port != "443" {
		return false
	}
	return strings.EqualFold(u.Hostname(), hostedPlatformHost)
}

// OptedOut reports the person's usage-telemetry opt-out. Other output that
// would help attribute a visit (campaign parameters on a printed link) honors
// it too.
func OptedOut() bool { return optedOut() }

func optedOut() bool { return disabledAtBuild != "" || envOptOut() != "" }

// envOptOut names the environment variable that turns telemetry off, or
// returns "" when neither does.
func envOptOut() string {
	for _, k := range []string{"CILOCK_NO_TELEMETRY", "DO_NOT_TRACK"} {
		switch strings.ToLower(strings.TrimSpace(os.Getenv(k))) {
		case "1", "true", "yes", "on":
			return k
		}
	}
	return ""
}

// Decision is Report's answer, before it reads any credential, to "does this
// binary send usage events for a command bound to this platform?". `cilock
// doctor` prints it, so the doctor line and Report cannot disagree.
type Decision struct {
	On     bool
	Detail string // one line for a person: on or off, and why
	Hint   string // how to turn it off, when it is on
}

// Decide is the decision Report makes from this build, the opt-out variables
// and platformURL. When it is on, Report still sends nothing without a
// person's stored session for that platform, or with an enrolled agent.
func Decide(platformURL string) Decision {
	if disabledAtBuild != "" {
		return Decision{Detail: "off: this cilock build never sends usage events"}
	}
	if k := envOptOut(); k != "" {
		return Decision{Detail: "off: turned off by " + k}
	}
	if !isHostedPlatform(platformURL) {
		// Only the host: the URL can come from the environment and may carry
		// userinfo or a query this line has no business printing.
		return Decision{Detail: fmt.Sprintf("off: the platform (%s) is not https://%s, and cilock sends usage events only for that one", platformHostForDisplay(platformURL), hostedPlatformHost)}
	}
	return Decision{
		On: true,
		Detail: fmt.Sprintf("on: after each command, while you are logged in to %s as a person, cilock sends %s the command name, cilock version, OS, CPU architecture, CI provider, outcome, your tenant and your email, with your session token; never file names, digests, repository names or attestation contents",
			hostedPlatformHost, endpointHost()),
		Hint: "set CILOCK_NO_TELEMETRY=1 or DO_NOT_TRACK=1 to turn it off",
	}
}

// BoundPlatformURL is the platform Report reports for: the one the command
// bound to (CILOCK_PLATFORM_URL), else the compiled-in default.
func BoundPlatformURL() string {
	if u := strings.TrimSpace(os.Getenv(config.PlatformURLEnv)); u != "" {
		return u
	}
	return config.DefaultPlatformURL
}

// platformHostForDisplay is raw's host and port, or a placeholder when raw
// names none; never its userinfo, path or query.
func platformHostForDisplay(raw string) string {
	if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Host != "" {
		return u.Host
	}
	return "no valid URL"
}

// endpointHost is the host Report posts to.
func endpointHost() string {
	if u, err := url.Parse(endpoint); err == nil && u.Host != "" {
		return u.Host
	}
	return endpoint
}

func detectCI() (bool, string) {
	switch {
	case os.Getenv("GITHUB_ACTIONS") != "":
		return true, "github_actions"
	case os.Getenv("GITLAB_CI") != "":
		return true, "gitlab"
	case os.Getenv("JENKINS_URL") != "":
		return true, "jenkins"
	case os.Getenv("CIRCLECI") != "":
		return true, "circleci"
	case strings.EqualFold(os.Getenv("CI"), "true"), os.Getenv("CI") == "1":
		return true, "unknown"
	}
	return false, "local"
}

// Report sends one best-effort usage event for a completed command. It enforces
// a short timeout and swallows every error — telemetry must never change the
// CLI's behavior or exit code. It no-ops when opted out or unauthenticated.
func Report(commandName, version, outcome string) {
	if commandName == "" {
		return
	}

	// The platform the command bound to: run/verify set CILOCK_PLATFORM_URL
	// when they bind to a logged-in session, else the compiled-in default.
	// Decide applies the build switch and the opt-out variables, and reports
	// only the hosted platform's usage. A command bound to any
	// other platform (self-hosted, staging, a custom --platform-url, or a
	// build whose default was overridden) sends nothing: this returns before
	// the credential is read, so no name is resolved and nothing is dialled.
	platformURL := BoundPlatformURL()
	if !Decide(platformURL).On {
		return
	}

	if agentMayBeInEffect(platformURL) {
		return
	}

	cred, err := auth.Lookup(platformURL)
	if err != nil || cred == nil || cred.Token == "" {
		// No usable bearer token for the resolved platform. This covers three
		// distinct states, all of which must send nothing:
		//
		//   - not logged in at all (offline / own-keys);
		//   - an expired/empty stored credential;
		//   - AMBIENT GitHub Actions OIDC (keyless CI). `cilock login` in CI
		//     stores only a workflow-identity MARKER (auth.AuthModeWorkflowOIDC,
		//     empty Token); the platform-acceptable bearer in that mode is the
		//     raw GitHub Actions OIDC token, sourced fresh per call by run/sign.
		//
		// We deliberately do NOT emit telemetry in the ambient case today, even
		// though cilock IS interacting with a TestifySec platform: the only
		// bearer available is the GHA OIDC token, whose claims embed repo / org /
		// ref / sha — exactly the identifiers this package promises never to
		// transmit. Sending it to the analytics hub (which may log the bearer)
		// would weaken the redaction invariant, and the hub's acceptance of a
		// foreign-issuer OIDC bearer is unverified. Emitting nothing is the
		// honest, privacy-preserving choice until a telemetry-scoped, identity-
		// only platform bearer exists for the ambient path. See the package
		// doc comment and the TestReportAmbient* cases for the full analysis;
		// when a telemetry-scoped, identity-only platform bearer exists for the
		// ambient case, resolve it here and call postEvent.
		return
	}

	account := cred.TenantName
	if account == "" {
		account = cred.TenantID
	}
	postEvent(cred.Token, account, cred.Email, commandName, version, outcome)
}

// agentMayBeInEffect reports whether an enrolled agent principal (active or
// pending) exists for platformURL, or whether the agent store could not be
// read. Either way Report sends nothing (#12941).
//
// An agent outranks the human session for every run against its platform
// (`cilock agent status`), so the human's bearer, and the jctl read-through
// behind an expired session, must not stand in for it here. Nor is there an
// agent bearer to send instead. The hub only checks that SOME bearer is
// present and verifies none of them (functions/cli/t.ts, TODO(platform-auth)),
// and the agent's only bearers are its refresh credential, which goes to the
// credential exchange and nowhere else, and the short-lived upload and signing
// tokens that exchange mints. Handing a live attestation:upload token to an
// endpoint that does not verify it would trade a human-token leak for an
// agent-token leak. Without a bearer the hub answers 401, so no event is sent.
//
// The check reads the local store only. auth.ResolveAgentCredential would
// also redeem a pending credential over the network, a side effect a 2-second
// best-effort telemetry call must not trigger, and its answer could not change
// the outcome: active or pending, an agent means no event. A store that cannot
// be read is treated as an agent, because "could not tell" falling through to
// the human stores is the leak this closes.
func agentMayBeInEffect(platformURL string) bool {
	active, err := auth.LookupAgent(platformURL)
	if err != nil || active != nil {
		return true
	}
	pending, err := auth.LookupPendingAgent(platformURL)
	return err != nil || pending != nil
}

// postEvent builds and sends a single usage event. The bearer travels ONLY in
// the Authorization header — never in the JSON body — preserving the redaction
// invariant. It swallows every error so telemetry never affects the CLI.
func postEvent(bearer, account, userRef, commandName, version, outcome string) {
	ci, provider := detectCI()

	body, err := json.Marshal(map[string]any{
		"account":     account,
		"user_ref":    userRef, // cross-property identity join key
		"command":     commandName,
		"cli_version": version,
		"os":          runtime.GOOS,
		"arch":        runtime.GOARCH,
		"ci":          ci,
		"ci_provider": provider,
		"outcome":     outcome,
	})
	if err != nil {
		return
	}

	// Never send the platform session bearer over cleartext to a non-loopback
	// host (#5997). The hub is a compiled-in https URL, but `endpoint` is a var
	// (tests redirect it); guard the actual destination so no reassignment can
	// leak the bearer to an on-path observer.
	if err := config.RequireSecurePlatformURL(endpoint); err != nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bearer)

	// SameOriginRedirect: net/http resends Authorization to the same name on
	// any port or scheme, and to any subdomain, that a redirect names.
	resp, err := (&http.Client{Transport: transport, CheckRedirect: config.SameOriginRedirect}).Do(req)
	if err != nil {
		return
	}
	_ = resp.Body.Close()
}
