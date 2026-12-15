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

package options

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/sigstore/fulcio/pkg/certificate"
	"github.com/spf13/cobra"
)

type VerifyOptions struct {
	ArchivistaOptions          ArchivistaOptions
	VerifierOptions            VerifierOptions
	KMSVerifierProviderOptions KMSVerifierProviderOptions
	SignerOptions              SignerOptions
	KMSSignerProviderOptions   KMSSignerProviderOptions
	// PlatformURL derives archivista + TSA URLs the same way `cilock
	// run` does, so the verify-side of a cilock workflow uses the
	// same endpoint defaults the run-side wrote to. Pass `--platform-url ""`
	// to opt out (fully offline verification — no archivista lookup,
	// no platform-derived TSA verifier).
	PlatformURL           string
	KeyPath               string
	AttestationFilePaths  []string
	BundlePaths           []string
	OutputBundlePath      string
	PolicyFilePath        string
	ArtifactFilePath      string
	ArtifactDirectoryPath string
	AdditionalSubjects    []string
	// OCIRef is --oci <registry>/<repo>@sha256:<hex>: the image is a subject a
	// passed step must bind, and its attached attestations are evidence
	// (docs/design/cilock-oci-attach.md section 5).
	OCIRef                     string
	VSAOutFilePath             string
	VSATimestampServers        []string
	VSATimestampAllowHTTP      bool // --vsa-timestamp-allow-http, see RunOptions.TimestampAllowHTTP
	PolicyFulcioCertExtensions certificate.Extensions
	PolicyCARootPaths          []string
	PolicyCAIntermediatePaths  []string
	// PolicyCARootsPEM holds CA root certificates discovered from the platform
	// (the inlined trust bundle in /.well-known/judge-configuration), as raw
	// PEM. It supplements PolicyCARootPaths so a logged-in `cilock verify` trusts
	// the platform's keyless signing CA without the user passing a CA file. The
	// cli layer parses it the same way it parses --policy-ca-roots files. Empty
	// when discovery is unavailable or --platform-url "" opted out.
	PolicyCARootsPEM []byte
	// PlatformAnchorPEM is the discovery trust bundle ONLY when it matched the
	// trust-on-first-use pin, or was pinned now (docs/design/alps1-ceiling.md,
	// "The platform anchor"). It decides whether a leaf counts as platform
	// issued for the ALPS ceiling and nothing else. Never set from
	// --policy-ca-roots, a policy root id, embedded trust, or a bundle adopted
	// unpinned under --trust-discovery.
	PlatformAnchorPEM []byte
	// PlatformSigner is discovery's platform_signer, set only with
	// PlatformAnchorPEM: the anchor and the identity under it come together.
	PlatformSigner platformconfig.PlatformSigner
	// PlatformAnchorSource says which pin produced PlatformAnchorPEM:
	// AnchorSourceLoginSession or AnchorSourceExplicitPin, empty when none.
	PlatformAnchorSource string
	// PlatformAnchorSHA256 and PlatformAnchorPath are the operator's explicit
	// pin of the platform root (--platform-anchor-sha256, --platform-anchor):
	// docs/design/planned/verify-explicit-platform-anchor.md.
	PlatformAnchorSHA256 string
	PlatformAnchorPath   string
	// PlatformSignerSAN and PlatformSignerIssuer pin the platform signer's
	// exact Fulcio identity (--platform-signer-san, --platform-signer-issuer):
	// docs/design/planned/verify-explicit-signer-pin.md.
	PlatformSignerSAN    string
	PlatformSignerIssuer string
	// PlatformSignerSource says which pin produced PlatformSigner:
	// AnchorSourceLoginSession or AnchorSourceExplicitPin, empty when none.
	PlatformSignerSource string
	// BoundaryReceiptPath and NodeRegistrationPath are the ALPS 2 boundary
	// evidence read from files instead of looked up (offline vectors
	// and tests). Both or neither.
	BoundaryReceiptPath  string
	NodeRegistrationPath string
	// ClassMapPath and ChangedPathsPath select which class-scoped policy steps
	// apply (docs/class-map.md). ChangedPaths derives the change list from the
	// local git repository (merge-base of HEAD and BaseRef, default the remote
	// default branch). UnverifiedChangedPathsPath reads a caller-supplied list
	// instead; the two are mutually exclusive.
	ClassMapPath               string
	ChangedPaths               bool
	BaseRef                    string
	UnverifiedChangedPathsPath string
	// PolicyTSAChainPEM holds the platform TSA certificate chain discovered via
	// the platform's tsa_cert_chain_url, as raw PEM. It supplements
	// PolicyTimestampServers so a logged-in `cilock verify` can validate the
	// platform TSA's RFC3161 tokens without the user passing a chain file —
	// completing the flagless trust story the same way PolicyCARootsPEM does
	// for the policy-signer CA. Populated ONLY when the discovery CA trust
	// bundle was itself adopted (the GHSA #5988 TOFU-pinned decision), so the
	// timestamp-trust leg never outruns the CA-trust leg. Empty when discovery
	// is unavailable or --platform-url "" opted out.
	PolicyTSAChainPEM      []byte
	PolicyTimestampServers []string
	PolicyCommonName       string
	// ClientSide forces LOCAL verification under the platform-bound policy
	// even when a platform session could answer. The default for a
	// flagless-policy verify with a session is PLATFORM mode (verify-on-
	// demand): the platform verifies inline and answers with a VSA.
	ClientSide bool
	// CommitHash is the commit anchor for a platform verify — the immutable
	// name pipelines hold at their end. Unused in local mode.
	CommitHash     string
	PolicyDNSNames []string
	PolicyEmails   []string
	// PolicyMinAssurance requires the policy signer's leaf to carry at least this NIST 800-63B
	// assurance level (a policy countersigned by a person at AAL2).
	PolicyMinAssurance  string
	PolicyOrganizations []string
	PolicyURIs          []string
	// AlgorithmRetireAfter sets algorithm cutoffs (<id>=<RFC 3339 time>);
	// past one, a signer counts only when a countersign record by a pinned
	// key (CountersignKeySHA256) carries it
	// (docs/design/planned/evidence-countersignature.md, slice 3b).
	AlgorithmRetireAfter []string
	CountersignKeySHA256 []string

	// OutputFormat selects how the verify verdict is reported. "text"
	// (default) prints the human-readable evidence + binding line to
	// stderr. "json" additionally emits a single machine-readable verdict
	// object {passed, step, matchedSubject, slsaLevel?} to stdout so a CI
	// gate can branch without parsing logr prose. Set via --format; the -o
	// shorthand is a deprecated alias (#9311: -o is an output path on every
	// other command, so `verify -o out.json` read a path as a format).
	OutputFormat string

	// SLSALevel selects the built-in SLSA Build level verifier instead of a
	// policy (--slsa-level). Only 3 is supported: provenance signed by the
	// isolated provenance workflow, checked against its Fulcio certificate.
	SLSALevel int
	// SLSABuilderDigest is the commit of the provenance workflow the L3
	// policy pins (--slsa-builder-digest).
	SLSABuilderDigest string
	// SLSASourceRepo is the source repository the L3 policy expects,
	// "<owner>/<name>" (--slsa-source-repo).
	SLSASourceRepo string
	// SLSARoots are the CA roots the L3 policy trusts: "platform" (default)
	// and/or "public-sigstore".
	SLSARoots []string
	// SLSAPublicSigstoreCARootPaths and SLSAPublicSigstoreTimestampServers
	// are the public Sigstore Fulcio chain and TSA certificates, required
	// when SLSARoots names public-sigstore.
	SLSAPublicSigstoreCARootPaths      []string
	SLSAPublicSigstoreTimestampServers []string

	// Offline is a clear alias for --platform-url "": fully offline verify
	// (no Archivista lookup, no discovery, no platform-derived TSA). Mirrors
	// RunOptions.Offline so the run and verify sides share one opt-out idiom.
	Offline bool

	// PlatformDisabled is set by ResolvePlatformDefaults when the operator turned
	// the platform off (--platform-url "" or --offline): no session is looked up,
	// so a platform Archivista answers 401. Read to explain that failure.
	PlatformDisabled bool

	// NoEmbeddedTrust ignores the policy-signing trust compiled into this cilock
	// build (embeddedtrust). With it set, a released binary stops auto-trusting
	// its baked platform roots/signer and behaves like a stock build — verify
	// then requires explicit --policy-ca-roots / --policy-timestamp-servers /
	// --policy-* identity. Also settable via CILOCK_NO_EMBEDDED_TRUST (non-empty).
	NoEmbeddedTrust bool

	// TrustDiscovery opts in to (re-)trusting the platform's network-served
	// discovery trust_bundle_pem as the policy-signature CA roots. The discovered
	// bundle is trust-on-first-use pinned per platform; once pinned, a SILENTLY
	// CHANGED bundle is refused. Passing --trust-discovery accepts the current
	// bundle and re-pins it — the explicit operator acknowledgement required to
	// rotate a platform's policy-signer CA (GHSA #5988). Out-of-band
	// --policy-ca-roots always wins and makes this moot.
	TrustDiscovery bool

	// PolicyFulcioIssuerDiscovered records that ResolvePlatformDefaults took
	// PolicyFulcioCertExtensions.Issuer from the logged-in platform's discovery
	// document, so envelope mode can enforce it while never applying the
	// flag's GitHub Actions default.
	PolicyFulcioIssuerDiscovered bool

	// EnvelopePath selects envelope mode: verify one signed Pushgate approval
	// (the .approval.json History downloads) instead of a policy.
	EnvelopePath string
}

// OutputJSON reports whether the verify verdict should be emitted as a
// structured JSON object on stdout (set via --format json).
func (vo *VerifyOptions) OutputJSON() bool {
	return strings.EqualFold(vo.OutputFormat, "json")
}

// ValidateOutputFormat rejects a --format value that is neither text nor json.
// Before this, an unknown value fell through to the text verdict, so a path
// passed where the format is read (`-o out.json`, the #9311 repro) verified
// as if nothing had been asked for. The message names the flag that does
// write a file.
func (vo *VerifyOptions) ValidateOutputFormat() error {
	if strings.EqualFold(vo.OutputFormat, "text") || strings.EqualFold(vo.OutputFormat, "json") {
		return nil
	}
	return fmt.Errorf("unknown --format %q (want text|json); --format selects how the verdict is reported, "+
		"not where it is written — to write the verification summary attestation to a file use --vsa-outfile", vo.OutputFormat)
}

// ResolvePlatformDefaults derives verification trust from the configured
// --platform-url so a logged-in `cilock verify` needs no CA files or issuer
// flags. It mirrors RunOptions's resolution for the verify subset and, beyond
// the Archivista URL, fetches the platform discovery document
// (/.well-known/judge-configuration) and — only where the operator did NOT set
// the corresponding flag — derives:
//   - the policy-signer CA roots, from the inlined trust bundle (PolicyCARootsPEM);
//   - the policy-signer Fulcio OIDC issuer (PolicyFulcioCertExtensions.Issuer);
//   - the expected signer email, from the stored login session (PolicyEmails).
//
// Every derived value is overridable: an explicit --policy-ca-roots /
// --policy-fulcio-oidc-issuer / --policy-emails always wins. Pass --platform-url ""
// to opt out entirely (fully offline verify; operator supplies the files).
// Discovery is best-effort: a fetch failure leaves the explicit-flag behavior
// untouched. Call after flag parsing, before any verify logic runs.
//
// Note: unlike `cilock run`, we do NOT auto-populate PolicyTimestampServers —
// verify's PolicyTimestampServers expects file paths to CA cert bundles, not
// URLs. Discovery-derived TSA roots travel as raw PEM in PolicyTSAChainPEM
// (gated on the CA-bundle trust adoption below); embedded-trust TSA roots are
// applied in the cli layer.
//
// Returns an error only for a hard security stop: a logged-in platform whose
// discovery trust_bundle_pem has CHANGED since it was first pinned (TOFU), unless
// the operator re-pins with --trust-discovery (GHSA #5988). All other resolution
// is best-effort and never errors.
// platformWhenNoDefault fills in a build with no compiled-in platform (the
// cilock an appliance serves, #24907): the platform `cilock login` recorded,
// else none, which is an offline verify.
func (vo *VerifyOptions) platformWhenNoDefault(cmd *cobra.Command) {
	if vo.Offline || vo.PlatformURL != "" || cmd.Flags().Changed("platform-url") {
		return
	}
	if active := auth.ActivePlatformURL(); active != "" {
		vo.PlatformURL = active
		return
	}
	vo.Offline = true
}

func (vo *VerifyOptions) ResolvePlatformDefaults(cmd *cobra.Command) error { //nolint:gocyclo,gocognit // login-gated discovery + archivista + trust-derivation branches; each is a distinct, intentional resolution path and sits just over the threshold.
	// --offline is a clear alias for --platform-url "": clear the platform URL
	// so the explicit-disable path takes over (no Archivista/discovery/TSA).
	if vo.Offline {
		vo.PlatformURL = ""
	}
	vo.platformWhenNoDefault(cmd)
	platformExplicitlyDisabled := (cmd.Flags().Changed("platform-url") || vo.Offline) && vo.PlatformURL == ""
	vo.PlatformDisabled = platformExplicitlyDisabled
	// The explicit pin is decided before, and independently of, any login
	// session, from ONE discovery snapshot that the session path below reuses.
	disc, err := vo.applyExplicitPins(cmd, platformExplicitlyDisabled)
	if err != nil {
		return err
	}
	if platformExplicitlyDisabled {
		return nil
	}
	pc := platformconfig.Derive(vo.PlatformURL)
	// Attribute telemetry to this logged-in platform session (CILOCK_PLATFORM_URL)
	// so `cilock verify --platform-url X` is recorded against platform X, not the
	// compiled-in default. Mirrors RunOptions; only set when a credential exists.
	if cred, lookupErr := auth.Lookup(vo.PlatformURL); lookupErr == nil && cred != nil {
		_ = os.Setenv(platformconfig.PlatformURLEnv, auth.NormalizeURL(vo.PlatformURL))
	}
	// Archivista URL: use platform default if not explicitly overridden.
	if !cmd.Flags().Changed("archivista-server") {
		vo.ArchivistaOptions.Url = pc.Archivista
	}

	// Verification trust (CA roots, OIDC issuer, expected signer) is derived ONLY
	// for a platform the operator has actually logged in to. Without a session we
	// stop here — an unauthenticated verify must supply explicit --policy-ca-roots
	// / --policy-fulcio-oidc-issuer rather than trust whatever a (possibly
	// attacker-controlled) --platform-url advertises. The Archivista URL derived
	// above is not trust-sensitive: it only says WHERE to fetch evidence; the
	// signatures are still checked against explicit/embedded/discovered roots.
	//
	// Resolve through the provider seam (not the bare-Credential Lookup shim) so
	// the discovery-trust gate below can branch on the resolving source's DECLARED
	// capabilities (CapCanPinTrust) rather than on a re-derived persisted-bool: a
	// new credential source that cannot pin is fail-closed by construction (it
	// simply does not declare the capability). A nil resolved means no session.
	resolved, _ := auth.Resolve(vo.PlatformURL, auth.ForBearer)
	if resolved == nil {
		return nil
	}
	cred := resolved.Credential

	// Default the expected signer email to the session identity, so a user
	// verifying their own org's policy doesn't restate it.
	if len(vo.PolicyEmails) == 0 && cred.Email != "" {
		vo.PolicyEmails = []string{cred.Email}
	}
	// Enable Archivista by default when logged in (only defaulted, never
	// overriding an explicit choice), and attach the session bearer for
	// authenticated reads — origin-guarded so the platform token never travels to
	// a third-party --archivista-server. Opt out with --enable-archivista=false.
	if !cmd.Flags().Changed("enable-archivista") {
		vo.ArchivistaOptions.Enable = true
	}
	if !vo.ArchivistaOptions.hasExplicitAuthorization() && sameOrigin(vo.ArchivistaOptions.Url, pc.Archivista) {
		vo.ArchivistaOptions.Headers = append(vo.ArchivistaOptions.Headers, "Authorization: Bearer "+cred.Token)
	}

	// Fetch discovery and derive the policy-signer trust material. Discover itself
	// refuses non-https (except loopback), so trust is never sourced over
	// plaintext. Best-effort: on any failure the explicit-flag / embedded-trust
	// paths in the cli layer still apply.
	// Best-effort by contract: any Discover failure returns a nil Discovery, so
	// the nil-checks below cover every error case. We deliberately discard the
	// error (rather than returning it) — on failure the explicit-flag /
	// embedded-trust paths in the cli layer still apply.
	if disc == nil {
		disc, _ = platformconfig.Discover(vo.PlatformURL)
	}
	if disc == nil || disc.Signing == nil {
		return nil
	}
	// Adopt the discovery trust bundle as the policy-signature CA roots only when
	// the operator supplied none out-of-band. Out-of-band --policy-ca-roots always
	// wins (and never reaches the TOFU gate inside the helper).
	if err := vo.applyDiscoveryTrust(cred, resolved, disc); err != nil {
		return err
	}
	// TSA roots ride the SAME trust decision as the CA bundle: adopt the
	// platform's timestamp chain only when the discovery CA trust was itself
	// adopted just above (TOFU-pinned per GHSA #5988) AND the operator set no
	// --policy-timestamp-servers of their own. An operator-supplied chain file
	// always wins; embedded trust (release binaries) is applied additively in
	// the cli layer exactly as it is for CA roots. Fetch failures are
	// best-effort like the rest of discovery: the explicit-flag and
	// embedded-trust paths still apply. A chain that does not anchor in those
	// adopted CA roots is a refusal, not a fetch failure (#12617): the chain is
	// re-fetched every time, so the pinned roots are what vouch for it.
	if len(vo.PolicyCARootsPEM) > 0 && len(vo.PolicyTimestampServers) == 0 {
		chain, err := platformconfig.FetchTSACertChain(vo.PlatformURL, disc, vo.PolicyCARootsPEM)
		switch {
		case errors.Is(err, platformconfig.ErrTSAChainNotAnchored):
			return fmt.Errorf("platform %s: %w; refusing to trust its timestamps. "+
				"Pass --policy-timestamp-servers to supply the TSA chain out-of-band", vo.PlatformURL, err)
		case err == nil:
			vo.PolicyTSAChainPEM = chain
		}
	}
	if !cmd.Flags().Changed("policy-fulcio-oidc-issuer") && disc.Signing.FulcioOIDCIssuer != "" {
		vo.PolicyFulcioCertExtensions.Issuer = disc.Signing.FulcioOIDCIssuer
		vo.PolicyFulcioIssuerDiscovered = true
	}
	return nil
}

// applyExplicitPins validates the explicit root and signer pins and, when a root
// pin is given, applies both against ONE discovery snapshot, which it returns
// for the session path to reuse. It returns a nil snapshot when no root is
// pinned. A signer pin without a root pin, or a root pin without a platform,
// is refused: neither may degrade into an unpinned verify.
func (vo *VerifyOptions) applyExplicitPins(cmd *cobra.Command, platformDisabled bool) (*platformconfig.Discovery, error) {
	pin, err := vo.explicitAnchorPin(cmd)
	if err != nil {
		return nil, err
	}
	signerPin, err := vo.explicitSignerPin(cmd)
	if err != nil {
		return nil, err
	}
	if signerPin != nil && pin == nil {
		return nil, errors.New("--platform-signer-san / --platform-signer-issuer need a platform-anchor pin: " +
			"the registration must still chain to a root you pinned, so pass --platform-anchor-sha256 or --platform-anchor")
	}
	if pin == nil {
		return nil, nil
	}
	if platformDisabled || vo.PlatformURL == "" {
		return nil, fmt.Errorf("--platform-anchor / --platform-anchor-sha256 pin the root discovery serves, " +
			"so they need a platform: drop --offline / --platform-url \"\"")
	}
	disc, err := vo.applyExplicitAnchor(pin)
	if err != nil {
		return nil, err
	}
	if signerPin != nil {
		if err := vo.applySignerPin(disc, *signerPin); err != nil {
			return nil, err
		}
	}
	return disc, nil
}

// applyDiscoveryTrust adopts the discovery trust bundle as the policy-signature
// CA roots, gated by the trust-on-first-use pin (GHSA #5988). It is a no-op when
// the operator supplied trust out-of-band (--policy-ca-roots / --policy-ca-roots-pem)
// or the platform advertises no trust bundle — out-of-band trust always wins and
// never reaches the TOFU gate.
//
// Trust-on-first-use pin (GHSA #5988): the network-served trust bundle defines the
// CA roots that validate the very policies the platform serves. Without pinning, a
// compromised/malicious platform could silently swap in an attacker CA and make
// verify PASS against forged evidence. So we pin the bundle's SHA-256 on first
// adoption and refuse a later CHANGE unless the operator explicitly re-pins with
// --trust-discovery.
func (vo *VerifyOptions) applyDiscoveryTrust(cred *auth.Credential, resolved *auth.Resolved, disc *platformconfig.Discovery) error {
	if len(vo.PolicyCARootPaths) != 0 || len(vo.PolicyCARootsPEM) != 0 || disc.Signing.TrustBundlePEM == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(disc.Signing.TrustBundlePEM))
	spki := hex.EncodeToString(sum[:])
	switch {
	case cred.TrustBundleSPKI == "" || vo.TrustDiscovery:
		// First use for this platform, or an explicit operator re-pin.
		return vo.adoptFirstUseTrust(spki, resolved, disc)
	case cred.TrustBundleSPKI == spki:
		// Unchanged since it was pinned — safe to keep trusting it.
		vo.PolicyCARootsPEM = []byte(disc.Signing.TrustBundlePEM)
		vo.adoptPlatformAnchor(disc)
		return nil
	default:
		// Pinned bundle CHANGED with no operator opt-in. Refuse rather than
		// silently adopt the new (possibly attacker) CA. The bundle is NOT
		// adopted; the operator must re-pin with --trust-discovery (after
		// verifying the rotation is legitimate) or supply --policy-ca-roots.
		return fmt.Errorf(
			"platform %s now advertises a DIFFERENT policy-signer trust bundle than the one pinned on first use; "+
				"refusing to trust it silently. If this CA rotation is expected, re-run with --trust-discovery to re-pin, "+
				"or pass --policy-ca-roots to supply trust out-of-band (GHSA #5988)",
			vo.PlatformURL)
	}
}

// adoptFirstUseTrust handles the first-use / explicit-re-pin case of the TOFU gate:
// adopt the bundle and persist the pin so the NEXT resolve can detect a silent
// change. The pin can only be persisted onto a session whose source OWNS a
// credential store — declared by CapCanPinTrust. A jctl-sourced credential does NOT
// declare it (no cilock store entry to write onto), so a pin write would be a silent
// no-op: every resolve would see TrustBundleSPKI=="" and re-take THIS branch,
// re-adopting whatever bundle the platform then serves (the jctl gap in #6014, GHSA
// #5988). So gate on the DECLARED capability — fail-closed by construction for any
// source that cannot pin — rather than on a re-derived persisted-bool.
func (vo *VerifyOptions) adoptFirstUseTrust(spki string, resolved *auth.Resolved, disc *platformconfig.Discovery) error {
	// Refuse to adopt for an un-pinnable session unless the operator explicitly
	// opted in with --trust-discovery (an out-of-band --policy-ca-roots already
	// short-circuits before this block).
	if !resolved.Has(auth.CapCanPinTrust) {
		if !vo.TrustDiscovery {
			// CapabilityError names the missing capability for diagnostics;
			// the actionable operator guidance is the wrapping message (and is
			// the same guidance #6047 used for the un-pinnable case).
			return fmt.Errorf(
				"platform %s session cannot pin its discovery policy-signer trust bundle "+
					"(this looks like a jctl login, which has no cilock-store entry to pin onto); "+
					"refusing to silently trust the network-served bundle on first use. "+
					"Re-run with --trust-discovery to accept it explicitly, pass --policy-ca-roots to "+
					"supply trust out-of-band, or use a pinnable session (`cilock login`) (GHSA #5988): %w",
				vo.PlatformURL, &auth.CapabilityError{Source: resolved.Source, Want: auth.CapCanPinTrust})
		}
		// Un-pinnable session, but the operator explicitly opted in with
		// --trust-discovery. Adopt without a pin write (there is no store
		// entry to write onto); matches #6047's --trust-discovery path where
		// the no-op write's persisted=false was tolerated by the opt-in.
		vo.PolicyCARootsPEM = []byte(disc.Signing.TrustBundlePEM)
		return nil
	}
	// Pinnable (cilock-store) session: persist the pin so the NEXT resolve
	// can detect a silent change, THEN adopt. The write must precede the
	// adoption line, exactly as #6047 ordered it. A persisted=false here
	// would be a contract violation (the source declared CapCanPinTrust yet
	// has no store entry); treat it as a hard stop rather than adopt unpinned.
	persisted, err := auth.SetTrustBundleSPKI(vo.PlatformURL, spki)
	if err != nil {
		return fmt.Errorf("persist discovery trust-bundle pin for %s: %w", vo.PlatformURL, err)
	}
	if !persisted {
		return fmt.Errorf(
			"platform %s session declared it can pin trust (%s) but no credential store entry was found to pin onto; "+
				"refusing to adopt the discovery bundle unpinned (GHSA #5988)",
			vo.PlatformURL, auth.CapCanPinTrust)
	}
	vo.PolicyCARootsPEM = []byte(disc.Signing.TrustBundlePEM)
	vo.adoptPlatformAnchor(disc)
	return nil
}

// adoptPlatformAnchor takes the pinned bundle as the platform anchor, with the
// platform signer identity discovery publishes beside it.
func (vo *VerifyOptions) adoptPlatformAnchor(disc *platformconfig.Discovery) {
	// Without a signer pin, the signer rides the session's matched bundle pin
	// as it always has; the root pin alone never supplies it. With a signer
	// pin, applySignerPin already checked this same discovery snapshot against
	// the pin, and the session never replaces it.
	if ps := disc.Signing.PlatformSigner; ps != nil && vo.PlatformSignerSource != AnchorSourceExplicitPin {
		vo.PlatformSigner = *ps
		vo.PlatformSignerSource = AnchorSourceLoginSession
	}
	if vo.PlatformAnchorSource == AnchorSourceExplicitPin {
		return // the operator's pin decides the anchor
	}
	vo.PlatformAnchorPEM = vo.PolicyCARootsPEM
	vo.PlatformAnchorSource = AnchorSourceLoginSession
}

//nolint:funlen // each verify flag carries its own multi-line help text; splitting the registration loses readability
func (vo *VerifyOptions) AddFlags(cmd *cobra.Command) {
	vo.VerifierOptions.AddFlags(cmd)
	vo.ArchivistaOptions.AddFlags(cmd)
	vo.KMSVerifierProviderOptions.AddFlags(cmd)
	cmd.Flags().StringVar(&vo.PlatformURL, "platform-url", platformconfig.DefaultPlatformURL,
		"TestifySec platform URL (derives archivista + TSA URLs the same way `cilock run` does). "+
			"Pass --offline to opt out (fully offline verify — no archivista lookup, "+
			"no platform-derived TSA verifier).")
	cmd.Flags().BoolVar(&vo.Offline, "offline", false,
		"Fully offline verify — a clear alias for --platform-url \"\". No Archivista lookup, no platform "+
			"discovery, no platform-derived TSA verifier; trust comes only from --policy-* flags or embedded trust.")
	// Register --publickey BEFORE signer flags so it claims the -k shorthand.
	// The signer registry adds --signer-file-key-path and, for backward compat
	// with `cilock sign`/`cilock run`, wants to bind -k — but here on verify,
	// -k has meant --publickey for the policy signer long before VSA signing
	// was added. addFlags() detects the collision and falls back to the long
	// form (--signer-file-key-path) when -k is already taken.
	cmd.Flags().StringVarP(&vo.KeyPath, "publickey", "k", "", "Path to the policy signer's public key")
	// Signer flags (mirroring cilock sign / cilock run) so the emitted VSA
	// can be signed via the same --signer-* providers (file, fulcio, kms, etc.)
	// when --vsa-outfile is set. Without a signer, the VSA is written as an
	// unsigned in-toto Statement JSON.
	vo.SignerOptions.AddFlags(cmd)
	vo.KMSSignerProviderOptions.AddFlags(cmd)
	cmd.Flags().StringVar(&vo.VSAOutFilePath, "vsa-outfile", "",
		"Write the Verification Summary Attestation (VSA) DSSE envelope to this path. Written on both pass and fail — downstream policies can still inspect a FAILED VSA. Requires signer flags for a signed DSSE; without a signer, emits the unsigned in-toto Statement JSON. Its subjects are the verified artifacts, named as given: --subjects sha1:<sha> yields the subject sha1:<sha>, which a parent policy's external with commitSubject does not match (that matches only a subject spelled <commitSubject><sha>).")
	cmd.Flags().StringSliceVar(&vo.VSATimestampServers, "vsa-timestamp-servers", []string{},
		"Timestamp Authority Servers to use when signing the VSA envelope emitted via --vsa-outfile. Required when the VSA feeds a parent policy external with childPolicyDigest: the latest child VSA decides there, and a VSA without an RFC 3161 time is refused")
	cmd.Flags().BoolVar(&vo.VSATimestampAllowHTTP, "vsa-timestamp-allow-http", false, timestampAllowHTTPUsage)
	cmd.Flags().StringSliceVarP(&vo.AttestationFilePaths, "attestations", "a", []string{}, "Attestation files to test against the policy")
	cmd.Flags().StringSliceVar(&vo.BundlePaths, "bundle", []string{},
		"Attestation bundle file(s) to load envelopes from (tar.gz format produced by `cilock bundle create` or `--output-bundle`). Combines additively with --attestations and Archivista lookups.")
	cmd.Flags().StringVar(&vo.OutputBundlePath, "output-bundle", "",
		"After verify, write every envelope that was loaded (--attestations + --bundle + Archivista) to this path as a tar.gz bundle. Produces a portable evidence package for offline re-verify.")
	cmd.Flags().StringVarP(&vo.PolicyFilePath, "policy", "p", "", "Path to the policy to verify")
	cmd.Flags().StringVar(&vo.EnvelopePath, "envelope", "",
		"Verify one signed Pushgate policy-assignment approval (the .approval.json History downloads) instead of a policy: "+
			"its signature and RFC 3161 timestamp, that a human signed it, that it names its signer, and its sealed digest")
	cmd.Flags().StringVarP(&vo.ArtifactFilePath, "artifactfile", "f", "", "Path to the artifact subject to verify")
	cmd.Flags().StringVarP(&vo.ArtifactDirectoryPath, "directory-path", "", "", "Path to the directory subject to verify")
	cmd.Flags().StringSliceVarP(&vo.AdditionalSubjects, "subjects", "s", []string{}, "Additional subjects to lookup attestations")
	cmd.Flags().StringVar(&vo.OCIRef, "oci", "",
		"Verify an OCI image by digest, <registry>/<repo>@sha256:<hex>: read the attestations attached to it (cilock attach: bundle referrers and the cosign .att tag) as evidence, and fail unless a passed step binds the image digest")
	cmd.Flags().BoolVar(&vo.ClientSide, "client", false, "Verify locally under the platform-bound policy instead of asking the platform's verify door (which answers with a VSA)")
	cmd.Flags().StringVar(&vo.CommitHash, "commit", "", "Commit anchor for a platform verify: the commit whose evidence the bound policy is evaluated against. A local verify (-p, --client, or --offline) does not read it; name the commit there with --subjects sha1:<sha>")
	cmd.Flags().StringSliceVarP(&vo.PolicyCARootPaths, "policy-ca-roots", "", []string{}, "Paths to CA root certificates to use for verifying a policy signed with x.509")
	cmd.Flags().StringSliceVarP(&vo.PolicyCAIntermediatePaths, "policy-ca-intermediates", "", []string{}, "Paths to CA intermediate certificates to use for verifying a policy signed with x.509")
	cmd.Flags().StringSliceVarP(&vo.PolicyTimestampServers, "policy-timestamp-servers", "", []string{}, "Paths to the CA certificates for Timestamp Authority Servers to use when verifying policy signed with x.509")
	// Security: default to empty strings instead of wildcards so that x.509
	// certificate constraints are enforced by default. Wildcard defaults silently
	// accept any certificate matching the CA chain, bypassing intended identity
	// constraints. Users must explicitly opt into wildcards if desired.
	cmd.Flags().StringVar(&vo.PolicyCommonName, "policy-commonname", "", "The common name to use when verifying a policy signed with x.509")
	cmd.Flags().StringSliceVar(&vo.PolicyDNSNames, "policy-dns-names", []string{}, "The DNS names to use when verifying a policy signed with x.509")
	cmd.Flags().StringSliceVar(&vo.PolicyEmails, "policy-emails", []string{}, "The email addresses to use when verifying a policy signed with x.509")
	cmd.Flags().StringArrayVar(&vo.AlgorithmRetireAfter, "algorithm-retire-after", nil, "Retire a signature algorithm from a time, <id>=<RFC 3339 time> (e.g. ecdsa-p256-sha256=2027-01-01T00:00:00Z), repeatable. After it, a signer under that algorithm (a step's, an external attestation's, or the policy's own) counts only when an Archivista countersign record by a --countersign-key-sha256 key covers its envelope's exact stored bytes and states a created time (when the store first recorded them) before the cutoff; when the record was signed does not matter")
	cmd.Flags().StringArrayVar(&vo.CountersignKeySHA256, "countersign-key-sha256", nil, "Pin a countersign key by the SHA-256 of its SubjectPublicKeyInfo DER (64 lowercase hex), repeatable; only records by a pinned key carry a retired signer (with --algorithm-retire-after)")
	cmd.Flags().StringVar(&vo.PolicyMinAssurance, "policy-min-assurance", "", "Require the x.509 policy signer's platform Fulcio leaf to carry at least this authenticator assurance level (aal1, aal2, aal3); a raw-key signer is refused when set")
	cmd.Flags().StringSliceVar(&vo.PolicyOrganizations, "policy-organizations", []string{}, "The organizations to use when verifying a policy signed with x.509")
	cmd.Flags().StringSliceVar(&vo.PolicyURIs, "policy-uris", []string{}, "The URIs to use when verifying a policy signed with x.509")
	cmd.Flags().StringVar(&vo.BoundaryReceiptPath, "boundary-receipt", "", "A launch-boundary DSSE envelope to verify the collection's ALPS 2 boundary against (with --node-registration). "+
		"Offline: the node's revocation is never checked, so the boundary is reported but never credited (revocation_unchecked_offline)")
	cmd.Flags().StringVar(&vo.ClassMapPath, "class-map", "", "A class map file (JSON) mapping path globs to review classes. With --changed-paths, decides which class-scoped policy steps (appliesTo) are required")
	cmd.Flags().BoolVar(&vo.ChangedPaths, "changed-paths", false, "Derive the change under verification from the local git repository: base is the merge-base of HEAD and --base-ref, head is HEAD. With --class-map, decides which class-scoped policy steps (appliesTo) are required. A diff that cannot be read in full is incomplete, so every class-scoped step is required")
	cmd.Flags().StringVar(&vo.BaseRef, "base-ref", "", "With --changed-paths, the ref whose merge-base with HEAD starts the change (default: the remote default branch, origin/HEAD)")
	cmd.Flags().StringVar(&vo.UnverifiedChangedPathsPath, "unverified-changed-paths", "", "UNVERIFIED: read the change list from FILE as JSON ({\"complete\": true, \"changes\": [{\"path\": ..., \"old_path\": ...}]}) instead of deriving it. The party being verified can write that file, so this warns and the verify result records changeList.source=unverified. Exclusive with --changed-paths")
	cmd.Flags().StringVar(&vo.NodeRegistrationPath, "node-registration", "", "The node-registration DSSE envelope naming the receipt's node key (with --boundary-receipt)")

	cmd.Flags().BoolVar(&vo.NoEmbeddedTrust, "no-embedded-trust", false,
		"Ignore the policy-signing trust compiled into this cilock build (see `cilock version`). "+
			"The binary stops auto-trusting its baked platform roots/signer; verify then requires "+
			"explicit --policy-ca-roots / --policy-timestamp-servers / --policy-* identity. "+
			"Also settable via CILOCK_NO_EMBEDDED_TRUST.")

	cmd.Flags().BoolVar(&vo.TrustDiscovery, "trust-discovery", false,
		"Accept and (re-)pin the platform's network-served discovery trust bundle as the policy-signature "+
			"CA roots. The bundle is trust-on-first-use pinned per platform; once pinned, a CHANGED bundle is "+
			"refused unless you pass this flag to acknowledge the rotation. Out-of-band --policy-ca-roots always wins.")

	cmd.Flags().StringVar(&vo.PlatformAnchorSHA256, "platform-anchor-sha256", "",
		"Pin the platform root certificate by the SHA-256 of its DER (64 lower-case hex). Verify fetches "+
			"--platform-url's discovery bundle and anchors ALPS principal issuance on that root only on an exact "+
			"match; a mismatch or an unreachable platform is an error. Needs no login session. Take the digest "+
			"from a source other than the platform being checked.")
	cmd.Flags().StringVar(&vo.PlatformAnchorPath, "platform-anchor", "",
		"Pin the platform root certificate from a PEM file holding exactly that one self-signed certificate. "+
			"Same check as --platform-anchor-sha256, which it excludes.")
	cmd.Flags().StringVar(&vo.PlatformSignerSAN, "platform-signer-san", "",
		"Pin the platform signer's email SAN, exactly. Needs --platform-signer-issuer and a platform-anchor pin. "+
			"Discovery's platform_signer must equal the pin byte for byte or verify refuses; with it, a "+
			"sessionless verify can credit an ALPS 2 node registration.")
	cmd.Flags().StringVar(&vo.PlatformSignerIssuer, "platform-signer-issuer", "",
		"Pin the platform signer's Fulcio OIDC issuer, exactly. Needs --platform-signer-san and a platform-anchor pin.")

	// Fulcio cert extensions.
	// Default the OIDC issuer to GitHub Actions: keyless policies in this
	// project are signed by the release workflow's GHA OIDC token, so this
	// is the overwhelmingly common case. It fails closed for other issuers
	// (a mismatching issuer is rejected) — override explicitly for non-GHA
	// keyless flows.
	cmd.Flags().StringVar(&vo.PolicyFulcioCertExtensions.Issuer, "policy-fulcio-oidc-issuer", "https://token.actions.githubusercontent.com",
		"The OIDC issuer expected in a valid Fulcio certificate (default: GitHub Actions). Override for non-GHA keyless flows, e.g. https://oauth2.sigstore.dev/auth.")
	cmd.Flags().StringVar(&vo.PolicyFulcioCertExtensions.BuildTrigger, "policy-fulcio-build-trigger", "",
		"Event or action that initiated the build.")
	cmd.Flags().StringVar(&vo.PolicyFulcioCertExtensions.SourceRepositoryDigest, "policy-fulcio-source-repository-digest", "",
		"Immutable reference to a specific version of the source code that the build was based upon.")
	cmd.Flags().StringVar(&vo.PolicyFulcioCertExtensions.RunInvocationURI, "policy-fulcio-run-invocation-uri", "",
		"Run Invocation URL to uniquely identify the build execution.")
	cmd.Flags().StringVar(&vo.PolicyFulcioCertExtensions.SourceRepositoryIdentifier, "policy-fulcio-source-repository-identifier", "",
		"Immutable identifier for the source repository the workflow was based upon.")
	cmd.Flags().StringVar(&vo.PolicyFulcioCertExtensions.SourceRepositoryRef, "policy-fulcio-source-repository-ref", "",
		"Source Repository Ref that the build run was based upon.")
	cmd.Flags().StringVar(&vo.PolicyFulcioCertExtensions.SourceRepositoryURI, "policy-fulcio-source-repository-uri", "",
		"Source repository URI the policy signer's build was based upon (glob-matched). The stable way to pin a keyless policy signer to a repo, e.g. https://github.com/testifysec/judge — unlike the cert SAN URI, which embeds the per-run ref and changes every release.")
	cmd.Flags().StringVar(&vo.PolicyFulcioCertExtensions.BuildConfigURI, "policy-fulcio-build-config-uri", "",
		"Build config (workflow) URI of the policy signer (glob-matched), e.g. https://github.com/testifysec/judge/.github/workflows/release.yml@* — pins WHICH workflow may sign a trusted policy without pinning the changing ref.")
	cmd.Flags().StringVar(&vo.PolicyFulcioCertExtensions.RunnerEnvironment, "policy-fulcio-runner-environment", "",
		"Runner environment of the policy signer (glob-matched), e.g. github-hosted or self-hosted.")

	cmd.Flags().IntVar(&vo.SLSALevel, "slsa-level", 0,
		"Verify SLSA Build level 3 with the built-in policy instead of -p: the artifact's SLSA v1 provenance must be signed by "+
			"aflock-ai/cilock-action's provenance.yml pinned at --slsa-builder-digest, on a GitHub-hosted runner, for a push, release "+
			"or workflow_dispatch run, and every subject must be in a build collection (-a) of the same run. Only 3 is supported.")
	cmd.Flags().StringVar(&vo.SLSABuilderDigest, "slsa-builder-digest", "",
		"With --slsa-level: the full commit SHA of provenance.yml your workflow pins (uses: ...provenance.yml@<sha>). A tag is refused.")
	cmd.Flags().StringVar(&vo.SLSASourceRepo, "slsa-source-repo", "",
		"With --slsa-level: the GitHub repository the artifact must be built from, <owner>/<name>. Provenance from any other repository, a fork included, is refused.")
	cmd.Flags().StringSliceVar(&vo.SLSARoots, "slsa-roots", []string{"platform"},
		"With --slsa-level: the Fulcio roots to trust, 'platform' (the platform CA from --policy-ca-roots or this build's embedded trust) "+
			"and/or 'public-sigstore' (needs --slsa-public-sigstore-ca-roots and --slsa-public-sigstore-timestamp-servers)")
	cmd.Flags().StringSliceVar(&vo.SLSAPublicSigstoreCARootPaths, "slsa-public-sigstore-ca-roots", []string{},
		"With --slsa-roots public-sigstore: PEM files holding the public Sigstore Fulcio root and intermediates")
	cmd.Flags().StringSliceVar(&vo.SLSAPublicSigstoreTimestampServers, "slsa-public-sigstore-timestamp-servers", []string{},
		"With --slsa-roots public-sigstore: PEM files holding the timestamp authority certificates for public Sigstore signatures")

	cmd.Flags().StringVarP(&vo.OutputFormat, "format", "o", "text",
		"How to report the verdict. 'text' (default) prints human-readable evidence + the matched-subject "+
			"binding line to stderr. 'json' additionally emits a single machine-readable verdict object "+
			"{passed, step, matchedSubject, slsaLevel} to stdout so a CI gate can branch without parsing logs. "+
			"Branch on cilock's EXIT CODE, never on grepped output: 'if cilock verify ...; then'. Piping to "+
			"tail/grep replaces the exit code with the pipe's and masks a verification failure.")
	// -o is an output PATH on every other command (run, sign, bundle create,
	// policy draft/from-bundles/from-commit). Here it selected a format, so
	// `verify -o out.json` silently chose an unknown format instead of failing
	// (#9311). The shorthand keeps working for existing scripts, prints a
	// one-line notice, and is gone from --help; spell --format.
	_ = cmd.Flags().MarkShorthandDeprecated("format", "use --format")

	cmd.MarkFlagsRequiredTogether("policy")
	// NOTE: policy-trust sources (publickey / policy-ca* / verifier-kms-ref) are
	// NOT enforced via MarkFlagsOneRequired here, because a cilock built with
	// embedded policy trust (see internal/embeddedtrust) needs none of them. The
	// requirement is enforced in runVerify, which is embedded-trust-aware and
	// emits a clearer error.
	// Note: we deliberately do NOT MarkFlagsOneRequired here. The
	// custom check in runVerify gives a much better error — it lists
	// candidate sha256 digests pulled from any supplied --attestations
	// / --bundle files so the operator can paste one into --subjects.
	// cobra's group-required error fires too early to see those.
}
