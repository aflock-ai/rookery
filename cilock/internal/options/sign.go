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
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/spf13/cobra"
)

type SignOptions struct {
	SignerOptions            SignerOptions
	KMSSignerProviderOptions KMSSignerProviderOptions
	DataType                 string
	OutFilePath              string
	InFilePath               string
	TimestampServers         []string
	TimestampAllowHTTP       bool   // --timestamp-allow-http, see RunOptions.TimestampAllowHTTP
	PlatformURL              string // TestifySec platform URL — derives fulcio + tsa URLs for keyless signing
	// MaxAttestationBytes is the largest input `cilock sign` will sign
	// (--max-attestation-bytes, CILOCK_MAX_ATTESTATION_BYTES, default 4 MiB;
	// 0 = unlimited). RunE resolves the precedence into this field.
	MaxAttestationBytes ByteSize
	// Countersign signs with every configured signer (--countersign); see
	// CountersignFlag.
	Countersign bool
	// Offline is a clear alias for --platform-url "": sign with the configured
	// --signer-* key only, no session lookup, no keyless exchange, no platform
	// TSA. Mirrors RunOptions.Offline and VerifyOptions.Offline so a script
	// can pass one common flag set to run, sign and verify (#9311).
	Offline bool
}

var RequiredSignFlags = []string{
	"infile",
	"outfile",
}

func (so *SignOptions) AddFlags(cmd *cobra.Command) {
	so.SignerOptions.AddFlags(cmd)
	so.KMSSignerProviderOptions.AddFlags(cmd)
	cmd.Flags().StringVarP(&so.DataType, "datatype", "t", "https://witness.testifysec.com/policy/v0.1", "The URI reference to the type of data being signed. Defaults to the Witness policy type, or https://aflock.ai/policy/v0.2 when unset and a policy step declares about")
	cmd.Flags().StringVarP(&so.OutFilePath, "outfile", "o", "", "File to write signed data. Defaults to stdout")
	cmd.Flags().StringVarP(&so.InFilePath, "infile", "f", "", "Witness policy file to sign")
	cmd.Flags().StringSliceVar(&so.TimestampServers, "timestamp-servers", []string{}, "Timestamp Authority Servers to use when signing envelope")
	cmd.Flags().BoolVar(&so.TimestampAllowHTTP, "timestamp-allow-http", false, timestampAllowHTTPUsage)
	cmd.Flags().StringVar(&so.PlatformURL, "platform-url", platformconfig.DefaultPlatformURL,
		"TestifySec platform URL — derives the Fulcio and TSA URLs for keyless signing "+
			"(default "+platformconfig.DefaultPlatformURL+"). Run 'cilock login' first to sign a "+
			"policy keyless as yourself; the stored session is exchanged for a short-lived Fulcio "+
			"certificate. Pass --platform-url \"\" to opt out (sign with --signer-* only, no platform).")
	cmd.Flags().BoolVar(&so.Offline, "offline", false,
		"Sign with no platform integration — a clear alias for --platform-url \"\". No session lookup, "+
			"no keyless exchange, no platform timestamp; requires a local signer such as -k/--signer-file-key-path.")

	AddMaxAttestationBytesFlag(cmd, &so.MaxAttestationBytes)
	AddCountersignFlag(cmd, &so.Countersign)

	cmd.MarkFlagsRequiredTogether(RequiredSignFlags...)
}

// ResolvePlatformDefaults derives the Fulcio + TSA URLs from --platform-url and,
// when the user has logged in (`cilock login`), exchanges the stored session
// credential for a short-lived OIDC token the platform's Fulcio trusts — so a
// policy can be signed keyless with minimal flags. It mirrors the run command's
// resolution (see RunOptions.ResolvePlatformDefaults) for the signing subset:
// no archivista/attestor wiring, just the signer + timestamper.
//
// Pass --platform-url "" to opt out entirely (sign with the configured
// --signer-* only). Best-effort and fail-open: a missing/expired session, or an
// explicit --signer-fulcio-* choice, leaves signing exactly as it was.
func (so *SignOptions) ResolvePlatformDefaults(cmd *cobra.Command) {
	// --offline is a clear alias for --platform-url "": no session lookup, no
	// keyless exchange, no platform TSA. With a local signer the derivation
	// below would already skip all three, so the early return is the
	// documented contract rather than a behaviour change for -k users; what
	// it guarantees is that no future platform derivation added below can
	// reach an offline sign.
	if so.Offline {
		so.PlatformURL = ""
		log.Info("--offline: signing with no platform (no session lookup, no keyless exchange, no platform TSA)")
		return
	}
	// Explicit-disable: the user passed --platform-url "" (changed + empty).
	if cmd.Flags().Changed("platform-url") && so.PlatformURL == "" {
		return
	}

	pc := platformconfig.Derive(so.PlatformURL)

	// Keyless signing — feed the fulcio signer an OIDC token the platform's Fulcio
	// trusts so a policy/blob signs keyless with minimal flags. Mirrors the run
	// command (RunOptions.applyPlatformCredential) for the signing subset:
	//   - logged-in session: exchange the stored session at /oauth/sign-token.
	//   - workflow-identity marker OR ambient CI OIDC (no stored token): mint a
	//     fresh GitHub Actions OIDC token carrying the Fulcio signing audience, so
	//     `cilock sign --platform-url X` signs keyless in CI with no `cilock login`
	//     step. A non-keyless `cilock sign -k key.pem` never selects fulcio.
	// LookupAny (not Lookup) so a workflow-identity marker — which carries no
	// stored token — is returned too; its signing comes from a freshly minted
	// ambient OIDC token, not a stored bearer.
	//
	// Precedence: an explicit non-fulcio signer (--signer-file-key-path / KMS /
	// SPIFFE / vault) wins over ambient/stored login. Skip the keyless apply so a
	// logged-in `cilock sign -k key.pem` resolves exactly one signer instead of
	// failing "only one signer is supported". The apply helpers already fail-closed
	// on this internally (fulcioSignerNeedsToken ⇒ nonFulcioSignerSelected); gating
	// here too keeps the precedence legible at the call site, is symmetric with the
	// TSA gate below, and is defense-in-depth if that inner guard is ever refactored.
	so.applyKeylessPlatformSigner(cmd, pc)

	// Give a selected fulcio signer a URL if it lacks one — selected by the
	// keyless exchange above OR by an explicit --signer-fulcio-token. Runs outside
	// the block so `cilock sign --platform-url X --signer-fulcio-token T` works
	// without login. No-op for local/KMS signing (fulcio unselected).
	ensureFulcioURL(cmd, pc.Fulcio)

	// Timestamp servers: add the platform TSA only when actually doing a keyless
	// platform signature. A purely local `cilock sign -k` should not get a platform
	// TSA appended. Explicit --timestamp-servers wins. Under --countersign the
	// keyless signature is on the envelope, so it is timestamped, and so is
	// every countersignature beside it.
	if fulcioSignerSelected(cmd) && !localSignerReplacesKeyless(cmd) && len(so.TimestampServers) == 0 {
		so.TimestampServers = []string{pc.TSA}
	}
}

// agentMayBeEnrolled reports an active, pending or expired agent for
// platformURL, or an agent store that cannot be read.
func agentMayBeEnrolled(platformURL string) bool {
	active, err := auth.LookupAgent(platformURL)
	if err != nil || active != nil {
		return true
	}
	pending, err := auth.LookupPendingAgent(platformURL)
	return err != nil || pending != nil
}

// applyKeylessPlatformSigner selects the platform's keyless fulcio signer from an
// ambient/stored login, unless an explicit non-fulcio signer (--signer-file-key-path
// / KMS / SPIFFE / vault) was chosen — that wins over ambient/stored login. Early
// returns keep the precedence flat; see ResolvePlatformDefaults for the full rationale.
//
// Every apply helper below also returns a signing-time token refresher, and this
// function deliberately discards all of them. The refresher exists because
// `cilock run` mints the token during option resolution and then requests the
// Fulcio certificate AFTER the wrapped command, a gap that can outlive a
// short-lived token. `cilock sign` wraps no command: the signature is produced
// in the same option-resolution window that minted the token, so there is
// nothing to refresh. If a wrapped or otherwise long-running step is ever added
// between here and the signature, wire the refresher through the way cli/run.go
// does (withFulcioTokenRefresh). The keyless-refresher sweep in
// run_keyless_refresher_sweep_test.go pins this split and fails if a new call
// site appears in neither category.
func (so *SignOptions) applyKeylessPlatformSigner(cmd *cobra.Command, pc platformconfig.PlatformConfig) {
	if localSignerReplacesKeyless(cmd) {
		return
	}
	// An agent enrolled for this platform (or an unreadable agent store) means
	// the human stores are not this machine's signing identity (#12941).
	// cli/sign.go refuses before reaching here; this keeps the exchange below
	// from ever running for any other caller. No token, so no keyless signer.
	if agentMayBeEnrolled(so.PlatformURL) {
		return
	}

	cred, lookupErr := auth.LookupAny(so.PlatformURL)
	if lookupErr != nil || cred == nil {
		// Not logged in, but possibly running in CI with an ambient OIDC identity
		// (ACTIONS_ID_TOKEN_REQUEST_URL/TOKEN present ⇒ permissions: id-token:
		// write). Sign keyless with the workflow identity directly — this is the
		// path the release pipeline takes (no `cilock login` step).
		if auth.WorkflowOIDCAvailable() {
			// Signing-time refresher deliberately discarded; see the note above.
			_, _ = applyWorkflowKeylessFulcioToken(cmd, pc.Fulcio, pc.OIDCClientID)
			return
		}
		// GitLab CI / Buildkite / CircleCI: the signer fetches the job's OIDC
		// token itself (#9839).
		selectAmbientCIFulcio(cmd, pc.Fulcio, osGetenv)
		return
	}

	if cred.AuthMode == auth.AuthModeWorkflowOIDC {
		// Signing-time refresher deliberately discarded; see the note above.
		_, _ = applyWorkflowKeylessFulcioToken(cmd, pc.Fulcio, pc.OIDCClientID)
		return
	}
	// Signing-time refresher deliberately discarded; see the note above.
	_, _ = applyKeylessFulcioToken(cmd, so.PlatformURL, pc.Fulcio, cred.Token)
}
