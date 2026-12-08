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
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/actionsjson"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/cilock/internal/telemetry"
	"github.com/aflock-ai/rookery/platformauth"
	"github.com/spf13/cobra"
)

// Doctor check outcome levels. An agent can branch on these without parsing
// prose; "fail" means a run/upload against this platform will not work as-is.
const (
	doctorPass = "pass"
	doctorWarn = "warn"
	doctorFail = "fail"
	doctorSkip = "skip"
)

// Doctor check NAMES. These are the stable identifiers an agent selects on in
// the JSON report (`.checks[] | select(.name=="upload-auth")`), so they are a
// published interface, not display strings — several are emitted from more
// than one branch and must agree exactly for a consumer to see one check
// rather than two.
const (
	checkNameLoggedIn          = "logged-in"
	checkNamePlatformReachable = "platform-reachable"
	checkNameFulcio            = "fulcio"
	checkNameTSA               = "tsa"
	checkNameArchivista        = "archivista"
	checkNameUploadAuth        = "upload-auth"
	checkNameCanSign           = "can-sign"
	checkNameTelemetry         = "telemetry"
)

// DoctorCheck is one preflight check in the doctor report.
type DoctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass | warn | fail | skip
	Detail string `json:"detail,omitempty"`
	Hint   string `json:"hint,omitempty"` // actionable remediation
}

// DoctorReport is the full preflight result: the platform it probed, the
// per-check outcomes, and a single ok rollup an agent can gate on.
type DoctorReport struct {
	PlatformURL string        `json:"platform_url"`
	OK          bool          `json:"ok"` // false if any check failed
	Checks      []DoctorCheck `json:"checks"`
	// Caller is set when cilockd answered: the verified identity the report
	// is about, whose credential stores the daemon does not read.
	Caller *mcptools.Caller `json:"caller,omitempty"`
}

// add appends a check and keeps the OK rollup in sync (any fail flips it).
func (r *DoctorReport) add(c DoctorCheck) {
	if c.Status == doctorFail {
		r.OK = false
	}
	r.Checks = append(r.Checks, c)
}

// DoctorCmd is the dry-run preflight: it answers, without running a build,
// "is my environment sane to attest against this platform?" — logged in?
// platform reachable? what are the Fulcio/TSA/Archivista destinations? will
// the login session actually authorize an upload (same-origin)? Agents love a
// single "is my environment sane" call before a multi-minute run.
//
// It is strictly READ-ONLY: it fetches the unauthenticated discovery document,
// inspects the local credential store, and asks the platform's sign-token
// check whether a human session may sign, which runs the exchange's gates and
// mints nothing (#25015). It deliberately does NOT perform a throwaway upload — writing test data into a real tenant is a side effect the
// operator didn't ask for. The same-origin + login checks report whether an
// upload WOULD be authorized.
func DoctorCmd() *cobra.Command {
	var platformURL string
	var archivistaServer string
	var jsonOut bool
	signerOpts := options.SignerOptions{}
	kmsOpts := options.KMSSignerProviderOptions{}
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Preflight check: is the environment sane to attest against the platform?",
		Long: `Preflight check (read-only, no build, no upload) of a cilock attestation
environment. Prints a green/red checklist:

  - logged in?            (local credential store)
  - platform reachable?   (.well-known/judge-configuration discovery)
  - Fulcio / TSA / Archivista destinations (derived + discovered)
  - upload authorization?  (login session origin matches Archivista origin)
  - can sign?             (the platform's sign-token check: AAL, scope, age, email)
  - usage telemetry on or off for this binary and platform, and how to turn it off
  - trust pool?           (with the run's --signer-* flags: does the tenant's
                           trust pool verify that signer? asked with a signed
                           probe the platform stores nothing for)

Use it before a multi-minute 'cilock run' to confirm signing + upload will
work, instead of discovering a misconfiguration after the build. Pass --json
for a machine-readable report an agent can gate on (report.ok).`,
		Example: `  # Check the default hosted platform
  cilock doctor

  # Check a self-hosted / standalone platform, machine-readable
  cilock doctor --platform-url https://judge.example.com --json

  # Check that the tenant's trust pool verifies the key the run signs with
  cilock doctor --signer-file-key-path signing.key`,
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var caller *mcptools.Caller
			if c, ok := daemonCaller(cmd); ok {
				caller = &c
			} else {
				bindDoctorPlatform(platformURL)
			}
			report := runDoctorChecksAs(platformURL, archivistaServer, caller)
			if caller == nil {
				checkLocalTrustPool(cmd, report, platformURL, archivistaServer, signerOpts, kmsOpts)
			}
			out := cmd.OutOrStdout()
			if jsonOut {
				if err := writeDoctorJSON(out, report); err != nil {
					return err
				}
			} else {
				writeDoctorHuman(out, report)
			}
			if !report.OK {
				// Non-zero exit so CI / an agent can gate on the rollup
				// without parsing output.
				return fmt.Errorf("cilock doctor: one or more checks failed")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL to probe (default "+platformconfig.DefaultPlatformURL+")")
	cmd.Flags().StringVar(&archivistaServer, "archivista-server", "", "Archivista server you intend to upload to (defaults to the platform's own); the upload-auth check compares its origin to your login session")
	cmd.Flags().BoolVar(&jsonOut, flagJSON, false, "Emit the preflight report as a single JSON object (report.ok is the rollup to gate on)")
	// The run's signer flags, for the trust-pool row (doctor_trust.go).
	signerOpts.AddFlags(cmd)
	kmsOpts.AddFlags(cmd)
	return cmd
}

// runDoctorChecksAs executes the read-only preflight and returns a structured
// report. Pure with respect to its side effects beyond the network discovery
// fetch + credential-store read, so the assembly is straightforward to reason
// about. Discovery and credential failures are reported as checks, never
// panics. With a cilockd caller the identity checks report that caller and
// that its stores stay in its own uid; the daemon's own stores are never read
// on a caller's behalf. The CLI passes nil.
func runDoctorChecksAs(platformURL, archivistaServer string, caller *mcptools.Caller) *DoctorReport {
	resolved := platformURL
	if resolved == "" {
		resolved = platformconfig.DefaultPlatformURL
	}
	pc := platformconfig.Derive(resolved)
	report := &DoctorReport{PlatformURL: pc.PlatformURL, OK: true, Caller: caller}
	if caller != nil {
		checkDaemonCaller(report, *caller)
	} else {
		checkLocalIdentity(report, resolved, archivistaServer, pc.Archivista)
	}

	// 2. Platform reachable + discovery.
	disc, discErr := platformconfig.Discover(resolved)
	checkPlatformReachable(report, discErr)

	// 3. Destinations: derived URLs, cross-checked against discovery when present.
	checkDestinations(report, pc, disc)

	// 4. Upload authorization was reported with the identity checks above.

	// 5. The daemon rows: measured where this cilock can, skip with the reason
	// where it cannot, and never a fail before a daemon signs anything.
	for _, c := range daemonChecks(context.Background(), daemonProbeAddr) {
		report.add(c)
	}

	// 6. Usage telemetry, for this binary and platform: the CLI's own process
	// sends it, so a daemon answering for a caller has nothing to say here.
	if caller == nil {
		checkTelemetry(report, telemetry.BoundPlatformURL())
	}

	// 7. A client config still registered against cilockd's old loopback URL
	// (cilockd-mcp-socket.md D13): this user's files, so not for a caller.
	if caller == nil {
		report.add(staleRegistrationCheck(staleRoots()))
	}

	return report
}

// checkLocalIdentity is check 1 for the CLI: the stores of the uid it runs as.
func checkLocalIdentity(report *DoctorReport, resolved, archivistaServer, platformArchivista string) {
	// 1. Logged in? (local credential store — no network)
	// Resolve through the provider seam with the expiry-INCLUSIVE mode: a usable
	// (ForDisplay) resolve filters out an expired credential and returns nil,
	// which checkLoggedIn would mislabel as "no stored session" (warn) and let
	// preflight pass on an expired login. The doctor must surface expiry as a hard
	// fail, so it needs to see the expired credential. (It must never SIGN with
	// it — checkUploadAuth treats an expired bearer as no bearer.) Resolving (not
	// the LookupAnyIncludingExpired shim) also yields the source + capability
	// posture, which checkLoggedIn prints as session provenance.
	resolvedCred, lookupErr := auth.Resolve(resolved, auth.IncludingExpired)
	var cred *auth.Credential
	posture := ""
	if resolvedCred != nil {
		cred = resolvedCred.Credential
		posture = resolvedCred.Posture()
	}
	archivistaTarget := archivistaServer
	if archivistaTarget == "" {
		archivistaTarget = platformArchivista
	}
	agent, agentPending := storedAgent(resolved)
	checkIdentity(report, resolved, cred, agent, agentPending, posture, lookupErr, archivistaTarget, platformArchivista)
}

// checkIdentity reports who this machine signs and uploads as. With no human
// session but an enrolled agent, the agent IS the identity: doctor used to warn
// "no stored session" and hint `cilock login` twice, steering an agent into the
// human's login (onbsim, 2026-09-25). A human session, when present, is checked
// as before and the agent changes nothing.
//
// A PENDING agent (delivered, never redeemed) signs nothing yet: it is a warn,
// not a pass, because the next run's exchange can still refuse it.
func checkIdentity(report *DoctorReport, platformURL string, cred *auth.Credential, agent *auth.AgentCredential, agentPending bool, posture string, err error, archivistaTarget, platformArchivista string) {
	if cred == nil && err == nil && agent != nil {
		if agentPending {
			report.add(DoctorCheck{
				Name:   checkNameLoggedIn,
				Status: doctorWarn,
				Detail: fmt.Sprintf("no human session; the enrolled agent %s in tenant %s is delivered but not yet activated, so it signs nothing until a `cilock run` redeems it", agent.AgentID, agent.TenantID),
				Hint:   "run `cilock agent status`: it must name a principal and an expiry",
			})
		} else {
			report.add(DoctorCheck{
				Name:   checkNameLoggedIn,
				Status: doctorPass,
				Detail: fmt.Sprintf("no human session; attestations sign as the enrolled agent %s in tenant %s", agent.AgentID, agent.TenantID),
			})
		}
		report.add(DoctorCheck{
			Name:   checkNameUploadAuth,
			Status: doctorWarn,
			Detail: "the enrolled agent's upload token comes from its credential exchange at run time, which doctor does not perform",
			Hint:   "run `cilock agent status`: it must name a principal and an expiry",
		})
		return
	}
	// A workflow-identity marker (`cilock login --workflow-identity`) stores no
	// bearer either: the run re-mints the job's token, so check that path too.
	noBearer := cred == nil || (cred.AuthMode == auth.AuthModeWorkflowOIDC && cred.Token == "")
	if noBearer && err == nil && agent == nil && doctorWorkflowOIDCAvailable() {
		// The marker's product is the `login --product` selection; the run
		// sends it to resolve-binding, so doctor does too.
		selector := ""
		if cred != nil {
			selector = cred.ProductID
		}
		checkAmbientCIIdentity(report, platformURL, selector)
		return
	}
	checkLoggedIn(report, platformURL, cred, posture, err)
	checkUploadAuth(report, cred, archivistaTarget, platformArchivista)
	checkCanSign(report, platformURL, cred, agent)
}

// doctorCheckSign asks the platform whether a session may sign; tests stub it.
var doctorCheckSign = auth.CheckSignToken

// checkCanSign asks the platform whether the stored human session may sign
// (#25015). The tenant's AAL requirement, the sign scope, the credential's age
// and the signer's email are decided server-side, and the API credential
// carries none of them, so only the platform can answer. Its check route runs
// sign-token's gates and mints nothing.
//
// FAIL CLOSED: an answer doctor could not read (unreachable, a platform that
// predates the route, a 5xx) is a fail, never a pass.
//
// An enrolled agent signs in place of the session (auth.ResolveSigningToken),
// and an expired or bearer-less session signs nothing through this door, so
// those are skipped rather than asked about.
func checkCanSign(report *DoctorReport, platformURL string, cred *auth.Credential, agent *auth.AgentCredential) {
	if cred == nil {
		return
	}
	switch {
	case agent != nil:
		report.add(DoctorCheck{Name: checkNameCanSign, Status: doctorSkip, Detail: "an enrolled agent signs on this machine in place of this session; run `cilock agent status`"})
		return
	case cred.AuthMode == auth.AuthModeWorkflowOIDC || cred.Token == "":
		report.add(DoctorCheck{Name: checkNameCanSign, Status: doctorSkip, Detail: "no stored session bearer to ask the platform about"})
		return
	case cred.Expired():
		report.add(DoctorCheck{Name: checkNameCanSign, Status: doctorSkip, Detail: "the stored session is expired (see logged-in)"})
		return
	}
	res, err := doctorCheckSign(platformURL, cred.Token)
	switch {
	case err == nil:
		report.add(DoctorCheck{Name: checkNameCanSign, Status: doctorPass, Detail: fmt.Sprintf("the platform will issue a signing identity for %s at %s", res.Email, res.AssuranceLevel)})
	case errors.Is(err, auth.ErrSignTokenRefused):
		report.add(DoctorCheck{Name: checkNameCanSign, Status: doctorFail, Detail: "the platform refuses this session a signing token: " + err.Error()})
	default:
		report.add(DoctorCheck{
			Name:   checkNameCanSign,
			Status: doctorFail,
			Detail: "could not ask the platform whether this session may sign: " + err.Error(),
			Hint:   "confirm the platform is reachable; a platform older than this cilock has no /oauth/sign-token/check, and the next run may still be refused",
		})
	}
}

// Ambient CI identity seams; tests stub them.
var (
	doctorWorkflowOIDCAvailable = auth.WorkflowOIDCAvailable
	doctorMintCIToken           = auth.FetchCIOIDCToken
	doctorResolveBinding        = platformauth.ResolveBinding
)

// checkAmbientCIIdentity reports a CI job with no stored session but its own
// OIDC identity (GitHub `id-token: write`, GitLab id_tokens). `cilock run`
// needs no `cilock login` there: it presents the job's token, and the
// platform accepts it when a `cilock trust` row matches. Doctor asks the same
// question the run asks first, resolve-binding with a login-audience token,
// which reads and never writes. The token is never printed; its `sub` is, so a
// 401 shows exactly what the trust row must match (#18640).
func checkAmbientCIIdentity(report *DoctorReport, platformURL, selectorProductID string) {
	base := strings.TrimRight(auth.NormalizeURL(platformURL), "/")
	token, err := doctorMintCIToken(platformconfig.Derive(base).OIDCLoginAudience)
	if err != nil {
		report.add(DoctorCheck{Name: checkNameLoggedIn, Status: doctorWarn, Detail: "no stored session; this CI job has an OIDC identity but no login-audience token: " + err.Error()})
		report.add(DoctorCheck{
			Name: checkNameUploadAuth, Status: doctorWarn,
			Detail: "could not check the CI identity: " + err.Error(),
			Hint:   options.CITrustHint(os.Getenv, base),
		})
		return
	}
	sub := unverifiedSubject(token)
	report.add(DoctorCheck{Name: checkNameLoggedIn, Status: doctorPass, Detail: "no stored session; `cilock run` authenticates as this CI job's OIDC identity " + sub})

	binding, err := doctorResolveBinding(base, token, selectorProductID)
	var notTrusted *platformauth.IdentityNotTrustedError
	switch {
	case err == nil:
		report.add(DoctorCheck{Name: checkNameUploadAuth, Status: doctorPass, Detail: fmt.Sprintf(
			"trusted CI identity %s (tenant %s, product %s)", sub, binding.TenantName, binding.ProductName)})
	case errors.As(err, &notTrusted):
		report.add(DoctorCheck{
			Name: checkNameUploadAuth, Status: doctorFail,
			Detail: fmt.Sprintf("%s answered %d to resolve-binding: no `cilock trust` row matches subject %s", base, notTrusted.Status, sub),
			Hint:   options.CITrustHint(os.Getenv, base),
		})
	case errors.Is(err, platformauth.ErrBindingUnavailable):
		report.add(DoctorCheck{Name: checkNameUploadAuth, Status: doctorWarn, Detail: "could not check the CI identity: " + err.Error()})
	default:
		report.add(DoctorCheck{Name: checkNameUploadAuth, Status: doctorFail, Detail: "the platform accepted CI identity " + sub + " but the run's product binding fails: " + err.Error()})
	}
}

// unverifiedSubject is the `sub` of a JWT, read without verifying it, for
// display only.
func unverifiedSubject(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) == 3 {
		if payload, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			var c struct {
				Sub string `json:"sub"`
			}
			if json.Unmarshal(payload, &c) == nil && c.Sub != "" {
				return c.Sub
			}
		}
	}
	return "(unknown subject)"
}

func checkLoggedIn(report *DoctorReport, platformURL string, cred *auth.Credential, posture string, err error) {
	if err != nil {
		report.add(DoctorCheck{Name: checkNameLoggedIn, Status: doctorWarn, Detail: fmt.Sprintf("could not read credential store: %v", err)})
		return
	}
	if cred == nil {
		report.add(DoctorCheck{
			Name:   checkNameLoggedIn,
			Status: doctorWarn,
			Detail: "no stored session for this platform",
			Hint:   fmt.Sprintf("run: cilock login --platform-url %s (a signed upload to a multi-tenant Archivista needs a tenant-scoped session token)", auth.NormalizeURL(platformURL)),
		})
		return
	}
	if cred.Expired() {
		report.add(DoctorCheck{
			Name:   checkNameLoggedIn,
			Status: doctorFail,
			Detail: "stored session is EXPIRED",
			Hint:   fmt.Sprintf("run: cilock login --platform-url %s", auth.NormalizeURL(platformURL)),
		})
		return
	}
	detail := "session present"
	if cred.AuthMode == auth.AuthModeWorkflowOIDC {
		detail = "workflow identity (GitHub Actions OIDC); signs keyless but a raw workflow identity maps to no tenant — upload needs --enable-archivista with a tenant-authorized path"
	} else if cred.TenantName != "" {
		detail = "session for tenant " + cred.TenantName
		if cred.Email != "" {
			detail += " (" + cred.Email + ")"
		}
	}
	// Append the session provenance (source + capability posture) so the operator
	// can see WHICH source vouched for the session and whether it can pin trust —
	// the property `cilock verify`'s GHSA #5988 gate keys on. Display-only.
	if posture != "" {
		detail += " — " + posture
	}
	report.add(DoctorCheck{Name: checkNameLoggedIn, Status: doctorPass, Detail: detail})
}

// bindDoctorPlatform binds this process to the platform --platform-url names,
// as `cilock verify` does, so the doctor's own usage event and its telemetry
// line are about the same platform. With no flag the binding is left alone.
func bindDoctorPlatform(platformURL string) {
	if platformURL != "" {
		_ = os.Setenv(platformconfig.PlatformURLEnv, auth.NormalizeURL(platformURL))
	}
}

// checkTelemetry prints telemetry.Decide, the same decision telemetry.Report
// makes, so the line cannot drift from what the binary does. Neither answer is
// a failure: it is information, and the hint says how to turn it off.
func checkTelemetry(report *DoctorReport, platformURL string) {
	d := telemetry.Decide(platformURL)
	report.add(DoctorCheck{Name: checkNameTelemetry, Status: doctorPass, Detail: d.Detail, Hint: d.Hint})
}

func checkPlatformReachable(report *DoctorReport, err error) {
	if err != nil {
		report.add(DoctorCheck{
			Name:   checkNamePlatformReachable,
			Status: doctorFail,
			Detail: fmt.Sprintf("discovery failed: %v", err),
			Hint:   "confirm the platform URL is correct and reachable; discovery is served at /.well-known/judge-configuration (https required except on loopback)",
		})
		return
	}
	report.add(DoctorCheck{Name: checkNamePlatformReachable, Status: doctorPass, Detail: "discovery document fetched"})
}

func checkDestinations(report *DoctorReport, pc platformconfig.PlatformConfig, disc *platformconfig.Discovery) {
	report.add(DoctorCheck{Name: checkNameFulcio, Status: doctorPass, Detail: pc.Fulcio})
	report.add(DoctorCheck{Name: checkNameTSA, Status: doctorPass, Detail: pc.TSA})

	archivistaDetail := pc.Archivista
	status := doctorPass
	// Cross-check the derived Archivista against discovery; a mismatch is a
	// loud signal the platform serves it elsewhere than the URL-derivation
	// assumes.
	if disc != nil && disc.ArchivistaURL != "" && !sameOriginDoctor(disc.ArchivistaURL, pc.Archivista) {
		status = doctorWarn
		archivistaDetail = fmt.Sprintf("%s (discovery advertises %s — they differ; pass --archivista-server to match)", pc.Archivista, disc.ArchivistaURL)
	}
	report.add(DoctorCheck{Name: checkNameArchivista, Status: status, Detail: archivistaDetail})
}

func checkUploadAuth(report *DoctorReport, cred *auth.Credential, archivistaTarget, platformArchivista string) {
	switch {
	case cred == nil || cred.Token == "" || cred.Expired():
		// No usable session token to attach — not logged in, a workflow
		// identity (which carries no stored bearer), or an EXPIRED session
		// (which would 401 just like a missing one; checkLoggedIn already
		// flagged the expiry as a hard fail).
		report.add(DoctorCheck{
			Name:   checkNameUploadAuth,
			Status: doctorWarn,
			Detail: "no session bearer to attach to an Archivista upload",
			Hint:   "a multi-tenant Archivista upload needs a tenant-scoped Judge API token — get one via 'cilock login' (the Fulcio signing token will 401 on /archivista/upload)",
		})
	case !sameOriginDoctor(archivistaTarget, platformArchivista):
		// The session bearer is scoped to the platform's own Archivista and
		// is withheld (fail-closed) when the target origin differs — the
		// silent sameOrigin footgun the spec calls out.
		report.add(DoctorCheck{
			Name:   checkNameUploadAuth,
			Status: doctorWarn,
			Detail: fmt.Sprintf("Archivista target %s differs from platform origin %s — the login session bearer will be WITHHELD (fail-closed 401)", archivistaTarget, platformArchivista),
			Hint:   "upload to the platform's own Archivista, or pass an explicit --archivista-headers Authorization for the third-party target",
		})
	default:
		report.add(DoctorCheck{Name: checkNameUploadAuth, Status: doctorPass, Detail: "login session will authorize uploads to " + archivistaTarget})
	}
}

// sameOriginDoctor reports whether two URLs share scheme+host. Mirrors the
// options.sameOrigin guard that actually withholds the session bearer, so the
// doctor's prediction matches run-time behavior. A parse failure returns false
// (matching the fail-closed guard).
func sameOriginDoctor(a, b string) bool {
	ua, err := url.Parse(a)
	if err != nil || ua.Host == "" {
		return false
	}
	ub, err := url.Parse(b)
	if err != nil || ub.Host == "" {
		return false
	}
	return platformauth.SameSchemeHost(ua.Scheme, ua.Host, ub.Scheme, ub.Host)
}

func writeDoctorJSON(w io.Writer, report *DoctorReport) error {
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal doctor report: %w", err)
	}
	if _, err := w.Write(actionsjson.Escape(append(b, '\n'))); err != nil {
		return fmt.Errorf("write doctor report: %w", err)
	}
	return nil
}

func writeDoctorHuman(w io.Writer, report *DoctorReport) {
	var b strings.Builder
	fmt.Fprintf(&b, "cilock doctor — preflight for %s\n", report.PlatformURL)
	for _, c := range report.Checks {
		fmt.Fprintf(&b, "  %s %-18s %s\n", doctorMark(c.Status), c.Name, c.Detail)
		if c.Hint != "" {
			fmt.Fprintf(&b, "       ↳ %s\n", c.Hint)
		}
	}
	if report.OK {
		b.WriteString("\nOK — environment looks sane to attest against this platform.\n")
	} else {
		b.WriteString("\nNOT OK — at least one check failed; fix the items above before running.\n")
	}
	_, _ = io.WriteString(w, b.String())
}

// doctorMark renders a status glyph for the human checklist.
func doctorMark(status string) string {
	switch status {
	case doctorPass:
		return "✓"
	case doctorWarn:
		return "!"
	case doctorFail:
		return "✗"
	default:
		return "-"
	}
}
