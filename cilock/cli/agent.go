// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/spf13/cobra"
)

// agentCommandName is the noun both `cilock agent …` and `cilock enroll agent`
// spell: the same thing, from two directions.
const agentCommandName = "agent"

// listCommandName is the `list` subcommand under agent, attestors and tools.
const listCommandName = "list"

// AgentCmd groups the enrolled-agent principal commands. An agent principal is
// a tenant-scoped, revocable identity a human enrolled at AAL2 on the platform;
// it signs under its own SPIFFE ID and is stored apart from `cilock login`, so
// an agent never presents the operator's human account.
func AgentCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:               agentCommandName,
		Short:             "Manage this machine's enrolled agent principal",
		Long:              "Store and inspect the enrolled agent credential this machine signs with.\n\nAn agent principal is separate from `cilock login`: it has its own SPIFFE identity,\nits own credential file, and it takes precedence over the human session when both\nare present for a platform.",
		DisableAutoGenTag: true,
	}
	cmd.AddCommand(AgentLoginCmd())
	cmd.AddCommand(AgentStatusCmd())
	cmd.AddCommand(AgentLogoutCmd())
	cmd.AddCommand(AgentMigrateCmd())
	cmd.AddCommand(AgentListCmd())
	cmd.AddCommand(AgentRemoveCmd())
	cmd.AddCommand(AgentBearerCmd())
	cmd.AddCommand(AgentFederationProofCmd())
	cmd.AddCommand(AgentBindNodeCmd())
	cmd.AddCommand(AgentEventCmd())
	cmd.AddCommand(AgentHookCmd())
	return cmd
}

// browserEnroll and activateEnrolledAgent are the two halves of the ceremony
// the command sequences: the browser approval (needs a human and a browser)
// and the redemption exchange (needs the platform). Package variables so the
// command's own decisions — flag validation, ordering, what it prints and
// when — are executed by tests without either.
var (
	browserEnroll         = auth.BrowserEnroll
	deviceEnroll          = auth.DeviceEnroll
	activateEnrolledAgent = auth.ActivateEnrolledAgent
	// pinEnrollTrust records the platform trust pin on the delivered
	// credential before it is activated (judge#13873).
	pinEnrollTrust = realPinEnrollTrust
	// What useDeviceFlow reads, so a test pins the environment instead of
	// inheriting whether its runner is an SSH session with no display.
	enrollGetenv = os.Getenv
	enrollGOOS   = runtime.GOOS
)

// uuidPattern admits the canonical 8-4-4-4-12 hex form of a tenant id.
var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// useDeviceFlow decides between the loopback and the device ceremony. An
// explicit --device wins either way. Otherwise the device flow is chosen when
// no local browser can plausibly complete the loopback: BROWSER=none, an SSH
// session (an opener would at best open a window on a screen nobody watches),
// or a Unix machine with neither X11 nor Wayland.
func useDeviceFlow(getenv func(string) string, goos string, changed, value bool) bool {
	if changed {
		return value
	}
	if getenv("BROWSER") == "none" || getenv("SSH_CONNECTION") != "" || getenv("SSH_TTY") != "" {
		return true
	}
	switch goos {
	case "linux", "freebsd", "openbsd", "netbsd":
		return getenv("DISPLAY") == "" && getenv("WAYLAND_DISPLAY") == ""
	}
	return false
}

// The platform's bounds on a principal's lifetime (judge-api's
// createAgentPrincipal refuses the same). Checked here too so a value the
// platform would refuse never opens a browser tab the human then approves for
// nothing.
const (
	agentTTLMin = 15 * time.Minute
	agentTTLMax = 7 * 24 * time.Hour
)

// EnrollCmd groups the enrollment ceremonies: `cilock enroll agent`.
func EnrollCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:               cmdEnroll,
		Short:             "Enroll an identity on the platform — a human approves in the browser",
		DisableAutoGenTag: true,
	}
	cmd.AddCommand(EnrollAgentCmd())
	return cmd
}

// enrollAgentLong is the help text of `cilock enroll agent`.
const enrollAgentLong = "Enroll an agent principal for this machine in one ceremony.\n\n" +
	"A browser window opens on the platform's enrollment page. A person signs in,\n" +
	"reviews what is being minted — name, tenant, repository scope, lifetime —\n" +
	"steps up to AAL2 (their passkey / second factor — required afresh for every\n" +
	"ceremony, not once per session), and confirms. The passkey locks in exactly\n" +
	"what was reviewed: the platform refuses anything else on that ceremony. It\n" +
	"then mints the principal\n" +
	"inside that very session and hands the one-time credential straight back to this\n" +
	"command, which stores it 0600 in the agent store and then redeems it with the\n" +
	"platform. Only that first exchange ACTIVATES the principal: a ceremony whose\n" +
	"credential never arrives leaves nothing the platform will ever accept.\n\n" +
	"The identity is TIME-BOUND. It stops signing at the lifetime the human confirmed\n" +
	"(eight hours by default, seven days at most) and cannot be extended; a new\n" +
	"ceremony mints a new principal. Nothing is pasted, nothing is printed, and\n" +
	"afterwards `cilock run` signs as the agent, never as the human.\n\n" +
	"An agent may run this command; it cannot complete it. The mutation only executes\n" +
	"behind a human session whose assurance level the PLATFORM observed, so there is\n" +
	"no flag, environment variable, or input that substitutes for the person.\n\n" +
	"On a machine with no local browser (a mint worker reached over SSH) use --device:\n" +
	"cilock prints a short code and a URL, a person approves on any device, and cilock\n" +
	"polls the platform for the sealed credential; nothing listens on a local port. It is\n" +
	"chosen automatically over SSH, with BROWSER=none, or on Linux with no display.\n" +
	"--tenant refuses an approval into any other organization, on either flow. Without it\n" +
	"the tenant of this machine's `cilock login` session is used; with neither, the\n" +
	"command refuses rather than accept an approval into any organization.\n" +
	"--approver refuses an approval by anyone but that person, a member of the same\n" +
	"organization included. It takes the device flow, the only one the platform can hold\n" +
	"to it; on the device flow the email of the `cilock login` session is used without it."

// EnrollAgentCmd runs the whole enrollment ceremony in one command: a browser
// opens, a human signs in and approves at AAL2, the minted credential lands in
// the agent store without ever being displayed, and the command REDEEMS it
// with the platform before it reports success.
func EnrollAgentCmd() *cobra.Command {
	var platformURL, displayName, repo, tenant, deviceKey, workloadTokenFile, approver string
	var ttl time.Duration
	var deviceFlag bool
	cmd := &cobra.Command{
		Use:   agentCommandName,
		Short: "Enroll this machine's agent identity — a human approves in the browser",
		Long:  enrollAgentLong,
		Example: "  # Enroll for a working day, bound to your organization, approved in the browser\n" +
			"  cilock enroll agent --tenant <tenant-uuid>\n\n" +
			"  # Pre-fill the label, repository scope and lifetime shown on the approve page\n" +
			"  cilock enroll agent --tenant <tenant-uuid> --name claude-on-coles-mbp --repo testifysec/judge --ttl 4h\n\n" +
			"  # On a headless or SSH-reached mint worker: print a code, approve on your laptop\n" +
			"  cilock enroll agent --device --tenant <tenant-uuid> --repo testifysec/judge\n\n" +
			"  # Only this person may approve, even among the organization's members\n" +
			"  cilock enroll agent --tenant <tenant-uuid> --approver you@example.com\n\n" +
			"  # In a Kubernetes pod: the projected ServiceAccount token is the credential\n" +
			"  cilock enroll agent --workload-token-file /var/run/secrets/platform/token --tenant <tenant-uuid>",
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			url := platformURL
			if url == "" {
				url = config.DefaultPlatformURL
			}
			// Same rule as login and agent login: refuse a cleartext non-loopback
			// platform before any flow runs — the callback this ceremony opens
			// will receive a long-lived signing secret.
			if err := config.RequireSecurePlatformURL(url); err != nil {
				return err
			}
			withKey := cmd.Flags().Changed("device-key")
			withWorkload := cmd.Flags().Changed("workload-token-file")
			if err := checkWorkloadFlags(withWorkload, withKey, workloadTokenFile, tenant, cmd.Flags().Changed("device"), deviceFlag); err != nil {
				return err
			}
			if err := checkEnrollTTLAndKey(cmd, ttl, withKey, withWorkload, deviceKey, deviceFlag); err != nil {
				return err
			}
			// The ceremony's callback stores the delivered credential PENDING,
			// beside whatever this machine already signs with — never over it.
			// A working identity is superseded only by one the platform has
			// redeemed.
			// A workload enrollment is always the device flow: a pod has no browser.
			device := enrollUsesDeviceFlow(enrollGetenv, enrollGOOS, withWorkload, cmd.Flags().Changed("device"), deviceFlag, cmd.Flags().Changed("approver"))
			bound, boundApprover, err := bindEnrollIdentity(cmd, url, tenant, approver, device)
			if err != nil {
				return err
			}
			params := auth.EnrollParams{DisplayName: displayName, Repo: repo, TTL: ttl, Tenant: bound, Approver: boundApprover, WorkloadTokenFile: workloadTokenFile}
			custody := ""
			if withKey {
				custody = deviceKey
			}
			res, activated, err := enrollAndActivate(cmd, url, params, device, custody)
			if err != nil {
				return err
			}
			cred := res.Cred
			// Identifiers only — the credential was stored inside the callback
			// and is deliberately not available here to print. What is printed
			// is the identity the PLATFORM answered with at redemption, not the
			// callback's claim about itself.
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "Enrolled. Agent principal for %s\n", auth.NormalizeURL(url))
			_, _ = fmt.Fprintf(out, "  tenant: %s\n  agent:  %s\n  spiffe: %s\n", cred.TenantID, cred.AgentID, activated.SPIFFEID)
			writeEnrollApprover(out, res)
			// Read back from the store, as status reads it, and only if the
			// store still holds THIS principal; a lookup failure reads unknown,
			// because a report never fails an enrollment that succeeded.
			var enrolled *auth.AgentCredential
			if stored, lookErr := auth.LookupAgent(url); lookErr == nil && stored != nil &&
				stored.TenantID == cred.TenantID && stored.AgentID == cred.AgentID {
				enrolled = stored
			}
			writeAgentScopeText(out, enrolled)
			if !cred.ExpiresAt.IsZero() {
				_, _ = fmt.Fprintf(out, "  expires: %s (%s from now; not extendable — a new ceremony mints a new principal)\n",
					cred.ExpiresAt.Local().Format("2006-01-02 15:04 MST"), time.Until(cred.ExpiresAt).Round(time.Minute))
			}
			_, _ = io.WriteString(out, enrolledSignerLine)
			return nil
		},
	}
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	cmd.Flags().StringVar(&displayName, "name", "", "Pre-fill the principal's display label on the approve page")
	cmd.Flags().StringVar(&repo, "repo", "", "Pre-select a repository scope on the approve page (owner/name)")
	cmd.Flags().DurationVar(&ttl, "ttl", 0, "Pre-select the principal's lifetime on the approve page (15m to 168h; the platform defaults to 8h)")
	cmd.Flags().BoolVar(&deviceFlag, "device", false, "Approve from another device: print a code instead of opening a local browser (default: on over SSH, with BROWSER=none, or with no display)")
	cmd.Flags().StringVar(&tenant, "tenant", "", "Refuse an approval into any organization but this tenant UUID (default: the tenant of this machine's cilock login session for the platform)")
	cmd.Flags().StringVar(&approver, "approver", "", "Device flow: refuse an approval by anyone but the platform user with this email, a member of the same organization included (default on the device flow: the email of this machine's cilock login session for the platform)")
	cmd.Flags().StringVar(&deviceKey, "device-key", "", "Device flow only: enroll a device-bound principal whose key is generated in this machine's TPM (\"tpm\") or, on macOS with the cilock-enclave helper installed beside cilock, its Secure Enclave (\"secure_enclave\"); --ttl may then be up to 8760h. Upgrade every cilock and jade on this machine first: the agent store moves to version 3, which older callers cannot read")
	cmd.Flags().StringVar(&workloadTokenFile, "workload-token-file", "", "Enroll a workload principal whose credential is the projected ServiceAccount token at this absolute path, re-read at every exchange (device flow; --tenant required; --ttl may be up to 8760h). The agent store moves to version 4, which older callers cannot read")
	return cmd
}

// lookupEnrollSession reads this machine's `cilock login` session for a
// platform, expired or not: an expired session still names the organization
// its human works in, and no bearer is taken from it.
var lookupEnrollSession = auth.LookupAnyIncludingExpired

// bindEnrollTenant returns the tenant an enrollment is bound to (#8980):
// --tenant when given, else the tenant this machine's `cilock login` session
// works in, else "" (unbound). A bound ceremony refuses a credential minted in
// any other organization on every flow (refuseCallbackIdentity, the device
// delivery, and the exchange's SPIFFE check behind both), which is what stops
// a process that read the ceremony URL from delivering a principal it minted in
// its own tenant. A session that cannot be read, or names no tenant or one that is not
// a UUID, refuses rather than enrolling unbound, and so does an enrollment with
// neither source (#25433): every caller now names its tenant (the mint workers'
// EnrollCommand, the Pushgate setup surfaces); see
// docs/design/planned/agent-enroll-callback-binding.md, Decided 3, 7 and 10. flagSet
// is whether --tenant was given at all: an explicitly empty value (an unset
// variable in a script) refuses, never falls through to the session (#25455).
func bindEnrollTenant(w io.Writer, platformURL, flag string, flagSet bool, session enrollSession) (string, error) {
	if flagSet {
		if strings.TrimSpace(flag) == "" {
			return "", errors.New("--tenant is empty: name the tenant UUID, or drop the flag to bind the login session's tenant")
		}
		return strings.ToLower(flag), nil
	}
	sess, err := session()
	if err != nil {
		return "", fmt.Errorf("read this machine's cilock login session to bind the enrollment to its organization (or pass --tenant): %w", err)
	}
	if sess == nil {
		return "", fmt.Errorf("no --tenant, and no cilock login session for %s: an enrollment bound to no organization would accept an approval into any of them, so it is refused; pass --tenant <tenant-uuid>, or run `cilock login --platform-url %s` first to bind the session's tenant", auth.NormalizeURL(platformURL), auth.NormalizeURL(platformURL))
	}
	bound := strings.ToLower(sess.TenantID)
	if !uuidPattern.MatchString(bound) {
		return "", fmt.Errorf("the cilock login session for %s names tenant %q, which is not a tenant UUID; pass --tenant, or bind the session with `cilock use`", auth.NormalizeURL(platformURL), sess.TenantID)
	}
	name := ""
	if sess.TenantName != "" {
		name = fmt.Sprintf(" (%q)", sess.TenantName)
	}
	_, _ = fmt.Fprintf(w, "Bound to tenant %s%s, the organization of your cilock login session: an approval into any other is refused. Pass --tenant to choose another.\n\n", bound, name)
	return bound, nil
}

// checkEnrollTTLAndKey admits --device-key and bounds --ttl by the tier it
// selects: 15m to 168h, or to 8760h with a device key.
func checkEnrollTTLAndKey(cmd *cobra.Command, ttl time.Duration, withKey, withWorkload bool, deviceKey string, deviceFlag bool) error {
	maxTTL := agentTTLMax
	if withKey {
		if err := checkDeviceKeyFlags(deviceKey, cmd.Flags().Changed("device"), deviceFlag); err != nil {
			return err
		}
		maxTTL = agentTTLMaxDeviceKey
	}
	if withWorkload {
		maxTTL = agentTTLMaxDeviceKey
	}
	if cmd.Flags().Changed("ttl") && (ttl < agentTTLMin || ttl > maxTTL) {
		return fmt.Errorf("--ttl %s is outside what the platform accepts: between %s and %s", ttl, agentTTLMin, maxTTL)
	}
	return nil
}

// checkWorkloadFlags admits --workload-token-file: never with --device-key,
// always with --tenant (the platform verifies the token against that
// organization's issuer), and never with an explicit --device=false.
func checkWorkloadFlags(withWorkload, withKey bool, tokenFile, tenant string, deviceChanged, deviceFlag bool) error {
	if !withWorkload {
		return nil
	}
	// An explicitly empty path (an unset variable) is a refusal, never a
	// silent fall back to a bearer enrolment.
	if strings.TrimSpace(tokenFile) == "" {
		return errors.New("--workload-token-file is empty: name the projected token file, or drop the flag")
	}
	if withKey {
		return errors.New("--workload-token-file and --device-key are two tiers; pass one")
	}
	if strings.TrimSpace(tenant) == "" {
		return errors.New("--workload-token-file needs --tenant: the platform verifies the token against that organization's issuer")
	}
	if deviceChanged && !deviceFlag {
		return errors.New("--workload-token-file enrolls over the device flow only; drop --device=false")
	}
	return nil
}

// enrollAndActivate runs the ceremony for the tier and activates what it
// delivered. REDEEM BEFORE CLAIMING: the platform created the principal
// pending; the exchange is what activates it, and only then is the delivered
// credential promoted to the one this machine signs with. A refusal means the
// ceremony did not produce an identity and the command fails; a transient
// failure keeps the credential pending for the next run to redeem.
func enrollAndActivate(cmd *cobra.Command, url string, params auth.EnrollParams, device bool, custody string) (*auth.DeviceEnrollResult, auth.AgentSigningIdentity, error) {
	if custody != "" {
		return enrollDeviceBound(cmd, url, params, custody)
	}
	res, err := runEnrollCeremony(cmd, url, params, device)
	if err != nil {
		return nil, auth.AgentSigningIdentity{}, err
	}
	activated, err := pinAndActivate(url, *res.Cred)
	return res, activated, err
}

// pinAndActivate takes the platform trust pin on the delivered (still pending)
// credential, then activates it. The pin is a trust boundary set at human
// activation: without one, `cilock run` never reports ALPS-1 on this machine,
// because the run-side anchor reads pins and never adopts a network bundle.
func pinAndActivate(url string, cred auth.AgentCredential) (auth.AgentSigningIdentity, error) {
	if err := pinEnrollTrust(url, cred); err != nil {
		return auth.AgentSigningIdentity{}, err
	}
	return activateEnrolledAgent(url, cred)
}

// realPinEnrollTrust fetches the platform's signing trust bundle the way
// `git verify` does and compare-and-sets its SHA-256 on cred, the pending
// credential this ceremony delivered. A bundle that disagrees with a pin
// already stored (this agent's or the human session's), or any failure to
// obtain or record one, refuses the enrollment and discards the pending
// credential so a later `cilock run` cannot redeem an enrollment that was
// refused. A previously active identity is never touched.
//
// delivered carries identifiers only (the ceremonies keep the bearer inside
// auth), so the pin and the discard compare against the stored pending entry
// those identifiers name; comparing delivered itself never matched a bearer
// principal and refused every such enrollment (judge#25165).
func realPinEnrollTrust(url string, delivered auth.AgentCredential) error {
	stored, err := auth.LookupDeliveredPendingAgent(delivered)
	if err != nil {
		return fmt.Errorf("enrollment refused, nothing was activated: read back the delivered credential: %w", err)
	}
	cred := *stored
	err = pinPendingTrust(url, cred)
	if err == nil {
		return nil
	}
	if _, delErr := auth.DeletePendingAgentIf(cred); delErr != nil {
		err = fmt.Errorf("%w (and the pending credential could not be discarded: %v)", err, delErr)
	}
	return fmt.Errorf("enrollment refused, nothing was activated: %w", err)
}

func pinPendingTrust(url string, cred auth.AgentCredential) error {
	platformURL := config.Derive(url).PlatformURL
	disc, err := discoverPlatform(platformURL)
	if err != nil {
		return fmt.Errorf("discover platform signing trust: %w", err)
	}
	if disc == nil || disc.Signing == nil || disc.Signing.TrustBundlePEM == "" {
		return errors.New("platform discovery advertised no Fulcio trust bundle to pin")
	}
	human, err := auth.LookupAnyIncludingExpired(platformURL)
	if err != nil {
		return fmt.Errorf("resolve platform trust pin: %w", err)
	}
	sum := sha256.Sum256([]byte(disc.Signing.TrustBundlePEM))
	return applyGitVerifyPin(platformURL, &cred, human, hex.EncodeToString(sum[:]))
}

// writeEnrollApprover names who approved and into which organization. The
// device flow is approved on another machine, so an enrollment the human did
// not make shows up here, not later. The loopback result carries neither.
func writeEnrollApprover(out io.Writer, res *auth.DeviceEnrollResult) {
	if res.TenantName != "" {
		_, _ = fmt.Fprintf(out, "  tenant name: %s\n", res.TenantName)
	}
	if res.ApproverEmail != "" {
		_, _ = fmt.Fprintf(out, "  approved by: %s\n", res.ApproverEmail)
	}
}

// runEnrollCeremony runs the device or the loopback ceremony and returns what
// it delivered. --tenant must be a UUID; both ceremonies enforce it.
func runEnrollCeremony(cmd *cobra.Command, url string, params auth.EnrollParams, device bool) (*auth.DeviceEnrollResult, error) {
	if params.Tenant != "" && !uuidPattern.MatchString(params.Tenant) {
		return nil, fmt.Errorf("--tenant %q is not a tenant UUID", params.Tenant)
	}
	if !device {
		cred, err := browserEnroll(url, params)
		if err != nil {
			return nil, err
		}
		return &auth.DeviceEnrollResult{Cred: cred}, nil
	}
	return deviceEnroll(cmd.Context(), url, params, func(userCode, uri, complete string) {
		_, _ = io.WriteString(cmd.OutOrStdout(), deviceEnrollPrompt(userCode, uri, complete))
	})
}

// enrolledSignerLine closes a successful enrollment.
const enrolledSignerLine = "`cilock run` against this platform now signs as this agent principal, not as a person's login session.\n"

// deviceEnrollPrompt is what the device flow prints while it waits.
func deviceEnrollPrompt(userCode, uri, complete string) string {
	return fmt.Sprintf("To enroll this agent, open %s on any device and enter the code:\n\n    %s\n\nOr open %s\n"+
		"A person signs in, reviews what is being enrolled, and confirms with a passkey.\n", uri, userCode, complete)
}

// AgentLoginCmd accepts a refresh credential minted by the platform's
// enrollment ceremony and stores it for this platform.
func AgentLoginCmd() *cobra.Command {
	var platformURL, tenantID, agentID string
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Store the enrolled agent credential this machine signs with",
		Long: "Store the refresh credential a human minted for this agent at enrollment.\n\n" +
			"The credential is read from STDIN by default so it never lands in shell history or a\n" +
			"process listing. It is written 0600 to cilock's own agent store, kept apart from the\n" +
			"`cilock login` session, and never printed again. The tenant and agent ids are NOT\n" +
			"secret — they are the SPIFFE path segments\n" +
			"(spiffe://<trust-domain>/tenant/<tenant-id>/agent/<agent-id>) every certificate this\n" +
			"credential buys will carry — so they are ordinary flags.",
		Example: "  # Read the credential from stdin (preferred)\n" +
			"  cilock agent login --platform-url https://platform.example.com \\\n" +
			"    --tenant-id <uuid> --agent-id <uuid> < credential.txt",
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			url := platformURL
			if url == "" {
				url = config.DefaultPlatformURL
			}
			// Refuse a cleartext non-loopback platform before the credential is
			// stored against it: this bearer mints signing certificates, and a
			// stored URL is the address every later exchange sends it to.
			if err := config.RequireSecurePlatformURL(url); err != nil {
				return err
			}
			// STDIN IS THE ONLY CHANNEL, deliberately. A --credential flag puts a
			// long-lived signing secret in argv, where it is readable by any
			// process on the host via /proc or `ps`, and is written verbatim into
			// shell history. Neither is recoverable after the fact: the operator
			// cannot un-log it, and rotating means re-enrolling. A flag that is
			// merely discouraged still gets used in a hurry, so the safe channel
			// is the only channel.
			read, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 1<<20))
			if err != nil {
				return fmt.Errorf("read the agent credential from stdin: %w", err)
			}
			credential := strings.TrimSpace(string(read))
			if credential == "" {
				return fmt.Errorf("no agent credential supplied; pipe the enrollment credential on stdin")
			}
			if tenantID == "" || agentID == "" {
				return fmt.Errorf("--tenant-id and --agent-id are required; they are the SPIFFE path segments this agent signs under")
			}
			if err := auth.SaveAgent(auth.AgentCredential{
				PlatformURL:       url,
				TenantID:          tenantID,
				AgentID:           agentID,
				RefreshCredential: credential,
			}); err != nil {
				return err
			}
			// The credential is deliberately absent from this output. It was
			// accepted once and is never shown again.
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "Stored agent credential for %s\n", auth.NormalizeURL(url))
			_, _ = fmt.Fprintf(out, "  tenant: %s\n  agent:  %s\n", tenantID, agentID)
			_, _ = fmt.Fprintf(out, "`cilock run --platform-url %s` now signs as this agent principal, not as your login.\n", auth.NormalizeURL(url))
			return nil
		},
	}
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	cmd.Flags().StringVar(&tenantID, "tenant-id", "", "Tenant UUID this agent is enrolled in (SPIFFE path segment)")
	cmd.Flags().StringVar(&agentID, "agent-id", "", "Agent principal UUID minted at enrollment (SPIFFE path segment)")
	return cmd
}

// AgentStatusCmd reports which agent principal this machine would sign as.
func AgentStatusCmd() *cobra.Command {
	var platformURL string
	var jsonOutput bool
	cmd := &cobra.Command{
		Use:   statusUse,
		Short: "Show the agent principal this machine would sign as",
		Example: "  # Which agent would sign on this machine, and until when\n" +
			"  cilock agent status\n" +
			"\n" +
			"  # The same as one JSON object, for a script\n" +
			"  cilock agent status --json --platform-url https://platform.example.com\n",
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			url := platformURL
			if url == "" {
				url = config.DefaultPlatformURL
			}
			cred, err := auth.LookupAgent(url)
			if err != nil {
				return err
			}
			pending, err := auth.LookupPendingAgent(url)
			if err != nil {
				return err
			}
			if jsonOutput {
				return writeAgentStatusJSON(cmd.OutOrStdout(), url, cred, pending, time.Now())
			}
			out := cmd.OutOrStdout()
			// A delivered credential the platform has not yet redeemed is not
			// an identity this machine signs with; it is named as what it is,
			// beside (or instead of) the one that does.
			if pending != nil {
				_, _ = fmt.Fprintf(out, "Pending for %s: agent %s (tenant %s) — delivered by a ceremony, not yet redeemed; the next `cilock run` (within ten minutes of enrollment) will try again.\n",
					auth.NormalizeURL(url), pending.AgentID, pending.TenantID)
			}
			if cred == nil {
				if pending == nil {
					_, _ = fmt.Fprintf(out, "No agent principal enrolled for %s.\n", auth.NormalizeURL(url))
				}
				return nil
			}
			// Identifiers only. The refresh credential is never displayed.
			_, _ = fmt.Fprintf(out, "Agent principal for %s\n", cred.PlatformURL)
			_, _ = fmt.Fprintf(out, "  tenant: %s\n  agent:  %s\n", cred.TenantID, cred.AgentID)
			// The active slot holds only what the platform has redeemed, and a
			// redemption pins the trust domain; a credential handed over by
			// `cilock agent login` has not been exchanged yet, and says so.
			if cred.TrustDomain == "" {
				_, _ = fmt.Fprintln(out, "  not yet redeemed: the platform has not answered this credential; the next `cilock run` will present it.")
			} else {
				_, _ = fmt.Fprintf(out, "  spiffe: spiffe://%s/tenant/%s/agent/%s\n", cred.TrustDomain, cred.TenantID, cred.AgentID)
			}
			// A report, as answered at the last exchange; it never sets the exit code.
			writeAgentScopeText(out, cred)
			// ONE READING OF ELIGIBILITY, TAKEN ONCE. CheckSigningEligibility is
			// the same function the pre-command gate in `cilock run` refuses on,
			// and its message is the same message, so the report an operator
			// reads and the gate that stops their build cannot drift apart. One
			// call, one clock read: two would be two verdicts.
			ineligible := cred.CheckSigningEligibility(time.Now())
			switch {
			// EXIT NON-ZERO, on the `cilock doctor` pattern: the human report
			// goes to stdout and a terse rollup error sets the code, so a script
			// can gate on a dead identity without parsing prose.
			case ineligible != nil:
				_, _ = fmt.Fprintf(out, "  EXPIRED: %s\n", ineligible)
				return fmt.Errorf("cilock agent status: the enrolled agent principal for %s is expired", auth.NormalizeURL(url))
			case !cred.ExpiresAt.IsZero():
				_, _ = fmt.Fprintf(out, "  expires: %s (%s from now)\n",
					cred.ExpiresAt.Local().Format("2006-01-02 15:04 MST"), time.Until(cred.ExpiresAt).Round(time.Minute))
			}
			_, _ = fmt.Fprintln(out, "  runs against this platform sign as this agent, taking precedence over `cilock login`.")
			return nil
		},
	}
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Emit public local status as one JSON object; does not check platform revocation")
	return cmd
}

// AgentLogoutCmd removes this machine's copy of the agent credential.
func AgentLogoutCmd() *cobra.Command {
	var platformURL string
	cmd := &cobra.Command{
		Use:   "logout",
		Short: "Remove this machine's agent credential",
		Example: "  # Remove this machine's agent credential for the default platform\n" +
			"  cilock agent logout\n" +
			"\n" +
			"  # ... for another platform (pass the same URL the agent enrolled with)\n" +
			"  cilock agent logout --platform-url https://platform.example.com\n",
		Long: "Remove all local agent credentials for the platform, active and pending.\n\n" +
			"This is a local delete, not a revocation: the principal stays valid on the\n" +
			"platform until a human revokes it there. To remove one agent and keep the\n" +
			"others, use `cilock agent remove <agent-id>`.",
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			url := platformURL
			if url == "" {
				url = config.DefaultPlatformURL
			}
			removed, err := auth.DeleteAgent(url)
			if err != nil {
				return err
			}
			// After the store write, so a jade exchange that reloads the
			// credential under the cache lock finds it gone.
			if err := auth.FlushJadeAWSSessions(); err != nil {
				return agentFlushFailure(removed, auth.NormalizeURL(url), err)
			}
			if !removed {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "No agent credential stored for %s.\n", auth.NormalizeURL(url))
				return nil
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed the local agent credential for %s; revoke the principal on the platform to end its authority.\n", auth.NormalizeURL(url))
			return nil
		},
	}
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	return cmd
}

// agentFlushFailure reports a logout whose credential delete ran but whose
// derived-session flush did not. It is an error, never a success line: the
// sessions it names are still live.
func agentFlushFailure(removed bool, platform string, err error) error {
	if removed {
		return fmt.Errorf("removed the local agent credential for %s, but %w", platform, err)
	}
	return fmt.Errorf("no agent credential stored for %s, but %w", platform, err)
}

// AgentMigrateCmd explicitly moves the local agent store to version 2. Nothing
// else changes the format: an older cilock (git's signing program, jade, a mint
// worker) cannot read version 2 and refuses to sign until it is upgraded.
func AgentMigrateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "migrate",
		Short: "Move the local agent store to version 2, which holds several agents per platform",
		Long: "Rewrite this machine's agent credential store as version 2.\n\n" +
			"Version 1 holds one agent per platform, and enrolling a second agent while the\n" +
			"first is live is refused there. Version 2 holds any number, and enrolling adds\n" +
			"an agent without evicting another. Every older cilock on this machine (the\n" +
			"installed binary git signs with, jade, mint workers) cannot read version 2 and\n" +
			"refuses to sign until upgraded, so upgrade them all first. No credential is\n" +
			"changed, and running it again does nothing.",
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			migrated, err := auth.MigrateAgentStore()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if !migrated {
				_, _ = fmt.Fprintln(out, "The agent store is already version 2 or later.")
				return nil
			}
			_, _ = fmt.Fprintln(out, "Migrated the agent store to version 2. An older cilock on this machine can no longer read it and refuses to sign until upgraded.")
			return nil
		},
	}
}

// AgentListCmd prints every local agent for one platform, never a bearer.
func AgentListCmd() *cobra.Command {
	var platformURL string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   listCommandName,
		Short: "List this machine's enrolled and pending agents for a platform",
		Long: "List every local agent credential for the platform: id, tenant, whether it is\n" +
			"active or pending, its recorded repository scope and expiry. Local records\n" +
			"only: the platform is not checked, so a revoked principal still appears.",
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			url := platformURL
			if url == "" {
				url = config.DefaultPlatformURL
			}
			out := cmd.OutOrStdout()
			var rows []string
			var entries []agentListEntry
			now := time.Now()
			for _, pending := range []bool{false, true} {
				agents, err := auth.ListAgents(url, pending)
				if err != nil {
					return err
				}
				for _, c := range agents {
					rows = append(rows, agentListRow(c, pending, now))
					entries = append(entries, newAgentListEntry(c, pending, now))
				}
			}
			if asJSON {
				return writeAgentListJSON(out, url, entries)
			}
			if len(rows) == 0 {
				_, _ = fmt.Fprintf(out, "No local agent credentials for %s.\n", auth.NormalizeURL(url))
				return nil
			}
			_, _ = fmt.Fprintf(out, "Local agents for %s (platform not checked; revocation is decided there):\n", auth.NormalizeURL(url))
			for _, r := range rows {
				_, _ = fmt.Fprintln(out, r)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	cmd.Flags().BoolVar(&asJSON, jsonFlag, false, jsonFlagUsage)
	return cmd
}

func agentListRow(c auth.AgentCredential, pending bool, now time.Time) string {
	state := "active"
	if pending {
		state = "pending (not yet redeemed)"
	}
	scope := "scope unknown"
	if c.Scope != nil {
		if c.Scope.Mode == auth.AgentScopeAll {
			scope = "scope all repositories"
		} else {
			scope = fmt.Sprintf("scope %d repositories", len(c.Scope.Repositories))
		}
		if !c.Scope.AnsweredAt.IsZero() {
			scope += " (answered " + c.Scope.AnsweredAt.UTC().Format("2006-01-02 15:04 MST") + ")"
		}
	}
	expiry := "expiry not recorded"
	switch {
	case c.Expired(now):
		expiry = "expired " + c.ExpiresAt.UTC().Format("2006-01-02 15:04 MST")
	case !c.ExpiresAt.IsZero():
		expiry = "expires " + c.ExpiresAt.UTC().Format("2006-01-02 15:04 MST")
	}
	return fmt.Sprintf("  %s  tenant %s  %s  %s  %s", c.AgentID, c.TenantID, state, scope, expiry)
}

// AgentRemoveCmd deletes one agent's local active and pending entries.
func AgentRemoveCmd() *cobra.Command {
	var platformURL string
	cmd := &cobra.Command{
		Use:   "remove <agent-id>",
		Short: "Remove one agent's local credential, keeping every other agent",
		Long: "Remove one agent's local credentials (active and pending) for the platform.\n" +
			"Every other agent stays. This is a local delete: the principal is not revoked\n" +
			"and stays valid on the platform until a human revokes it there.",
		Args:          cobra.ExactArgs(1),
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, args []string) error {
			url := platformURL
			if url == "" {
				url = config.DefaultPlatformURL
			}
			removed, err := auth.RemoveAgent(url, args[0])
			if err != nil {
				return err
			}
			// Every cached session goes, not only this agent's: the files are
			// keyed by a hash, and a flush costs each other agent one exchange.
			if err := auth.FlushJadeAWSSessions(); err != nil {
				return agentFlushFailure(removed, auth.NormalizeURL(url), err)
			}
			out := cmd.OutOrStdout()
			if !removed {
				_, _ = fmt.Fprintf(out, "No local agent %s for %s.\n", args[0], auth.NormalizeURL(url))
				return nil
			}
			_, _ = fmt.Fprintf(out, "Removed the local credential for agent %s on %s. The principal is not revoked; revoke it on the platform to end its authority.\n", args[0], auth.NormalizeURL(url))
			return nil
		},
	}
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	return cmd
}
