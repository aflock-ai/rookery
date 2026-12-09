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
	"fmt"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/spf13/cobra"
)

// AttestCmd is `cilock attest` — a thin wrapper over `cilock run`
// for consultative / state-snapshot attestors that don't need a
// wrapped command. Examples:
//
//	cilock attest -a github-review -k key.pem -o review.bundle.json -s review
//	cilock attest -a aws           -k key.pem -o iid.bundle.json    -s iid
//
// Internally we synthesize argv `["true"]` (or `["cmd","/c","exit"]`
// on Windows) and call runRun. Every other flag (-a, -k, -o, -s,
// --attestor-*) accepts the same shape as `cilock run`.
//
// The wrapped command_run attestor still records the no-op exec —
// that's intentional: it stamps the moment of attestation. If you
// want to ignore command_run entirely, use `-a <attestor>` selectively
// and `--ignore-command-exit-code`.
//
// Cobra positional args: attest takes no positional args. If you want
// a wrapped command, use `cilock run` instead.
// noopCommand is the POSIX no-op command cilock synthesizes as the wrapped
// argv for the command-less attest paths (`cilock attest`, `cilock attest
// vex`). The command_run attestor still records this exec, which is the point:
// it stamps the moment of attestation. Not to be confused with the string
// "true" used as a git config boolean value.
const noopCommand = "true"

func AttestCmd() *cobra.Command {
	o := options.RunOptions{
		AttestorOptSetters:       make(map[string][]func(attestation.Attestor) (attestation.Attestor, error)),
		SignerOptions:            options.SignerOptions{},
		KMSSignerProviderOptions: options.KMSSignerProviderOptions{},
	}

	cmd := &cobra.Command{
		Use:   "attest",
		Short: "Record attestations without wrapping a command",
		Long: `attest records one or more attestations against the current context,
without wrapping a child command. Use it for consultative attestors that
snapshot at-rest state — like github-review (PR review state for a commit),
aws (EC2 identity, in a cilock built with -tags aws_attestors), or any plugin that fires during the prematerial
stage and doesn't depend on a wrapped command's outputs.

Behind the scenes this is sugar for ` + "`cilock run -- true`" + ` — every
flag accepted by ` + "`cilock run`" + ` works identically here.`,
		Example: `  # Sign a design sign-off as yourself (browser login), even where an agent is enrolled
  cilock attest --human -s design-signoff -a git

  # Snapshot PR review state for HEAD in the current repo
  cilock attest -a github-review -k key.pem -o review.bundle.json -s review-head

  # Snapshot EC2 instance identity (on an EC2 host, with a cilock built with -tags aws_attestors)
  cilock attest -a aws -k key.pem -o iid.bundle.json -s iid

  # Snapshot a specific PR's review state from any working dir
  cilock attest -a github-review --attestor-github-review-repo aflock-ai/rookery --attestor-github-review-pr 153 -k key.pem -o review-pr153.bundle.json -s review-pr153`,
		SilenceErrors: true,
		SilenceUsage:  true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			// The same limits `cilock run` resolves: CILOCK_MAX_ATTESTATION_BYTES
			// and CILOCK_MAX_PRODUCTS apply to attest too.
			if err := resolveRunLimits(cmd, &o); err != nil {
				return err
			}
			// Inside a launch the node signs; this routes the run offline.
			ns, err := openNodeSigner(cmd, &o)
			if err != nil {
				return err
			}
			o.ResolvePlatformDefaults(cmd)
			o.SessionAction = attestAction(o.StepName, o.Attestations)
			// The enrolled-agent signing path fails closed: a refused credential
			// exchange must end the command, never continue on the human session.
			if err := o.AgentIdentityError(); err != nil {
				return err
			}
			// --validate-only reports and exits before anything is signed or
			// run, exactly as `cilock run` does (#9495). The synthesized
			// command is `true`, so there is no user command to resolve.
			if o.ValidateOnly {
				writeRunPreflight(o, nil, nil, preflightAttestorTooling(o.WorkingDir, o.Attestations))
				return nil
			}
			if ns != nil {
				return runRunWith(cmd.Context(), o, []string{noopCommand}, map[string]bool{
					flagAttestorProductIncludeGlob: cmd.Flags().Changed(flagAttestorProductIncludeGlob),
				}, nil, ns)
			}
			// The same fail-closed start gates `cilock run` applies (H18):
			// attest signs and stores evidence exactly as run does, so an
			// unlinkable product binding, or a stored principal that would
			// store nothing, must refuse here too, before anything is signed.
			if err := preRunGates(cmd, &o); err != nil {
				return err
			}

			signerProviders := providersFromFlags("signer", cmd.Flags())
			// The attestors run before the signature (cred-leak alone has
			// taken 404s), so attest re-mints the keyless token at signing
			// time exactly as run does.
			signers, err := loadRunSigners(cmd.Context(), &o, signerProviders)
			if err != nil {
				return withExit(exitConfig, fmt.Errorf("failed to load signers: %w", err))
			}

			// Synthesize a no-op wrapped command. `true` exists on every
			// POSIX system and on Windows under Git Bash / WSL. On native
			// Windows powershell users can run `cilock attest` and the
			// runRun path will exec the local `true` if available, or
			// fall back to whatever the shell resolves.
			userSetFlags := map[string]bool{
				flagAttestorProductIncludeGlob: cmd.Flags().Changed(flagAttestorProductIncludeGlob),
			}
			return runRun(cmd.Context(), o, []string{noopCommand}, userSetFlags, signerProviders, signers...)
		},
	}

	o.AddFlags(cmd)
	// Authoring a VEX document is recording an attestation without
	// wrapping a command, so it nests under attest rather than becoming
	// a verb of its own. attest's own flag-driven, no-subcommand
	// invocation is unaffected — cobra only routes to `vex` when that
	// literal first argument is present.
	cmd.AddCommand(AttestVexCmd())
	return cmd
}
