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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/cilock/internal/actionsjson"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/cilock/internal/policy"
	"github.com/spf13/cobra"
)

func PolicyValidateCmd() *cobra.Command {
	pvo := options.PolicyValidateOptions{}

	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Validate a Witness policy file",
		Long: `Validates a Witness policy file for correct schema, structure, and optionally verifies signatures.

An unsigned draft from 'cilock policy template' carries two empty platform trust
placeholders, roots.fulcio-root and timestampauthorities.platform-tsa, each
exactly {"certificate": ""}. The platform fills them when a human signs, so a
draft whose only gap is those placeholders PASSES as an unsigned draft (exit 0)
and is reported as not releasable. Any other empty or malformed root, and any
placeholder inside a signed envelope, is still an error. --strict refuses the
placeholders too.`,
		Example: `  # Validate a policy's schema and structure (unsigned input is the normal case)
  cilock policy validate -p policy.json

  # Require the complete, filled form (placeholders are errors)
  cilock policy validate -p policy.json --strict

  # Also verify the policy signature against a public key, as JSON
  cilock policy validate -p policy.json -k policy-pub.pem --format json

  # Refuse a policy that was never signed
  cilock policy validate -p policy.signed.json --require-signed`,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runValidatePolicy(cmd.Context(), pvo, cmd.OutOrStdout())
		},
	}

	pvo.AddFlags(cmd)
	return cmd
}

func runValidatePolicy(ctx context.Context, pvo options.PolicyValidateOptions, out io.Writer) error {
	policyBytes, err := os.ReadFile(pvo.PolicyFilePath)
	if err != nil {
		return fmt.Errorf("failed to read policy file: %w", err)
	}

	var verifier cryptoutil.Verifier
	if pvo.PublicKeyPath != "" {
		keyBytes, err := os.ReadFile(pvo.PublicKeyPath)
		if err != nil {
			return fmt.Errorf("failed to read public key: %w", err)
		}

		verifier, err = cryptoutil.NewVerifierFromReader(bytes.NewReader(keyBytes))
		if err != nil {
			return fmt.Errorf("failed to create verifier from public key: %w", err)
		}
	}

	result, err := validatePolicyInput(ctx, pvo, policyBytes, verifier)
	if err != nil {
		return err
	}
	if pvo.Strict {
		result.RequireFilledTrust()
		// Reported as errors now; the draft note would contradict them.
		result.Placeholders = nil
	}

	if pvo.OutputFormat == formatJSON {
		return outputJSON(out, result)
	}

	return outputText(out, result)
}

// validatePolicyInput validates either form of input. A signature is expected
// only when the caller says so (-k, --require-signed) or the input is already
// in the signed form (a DSSE envelope, which ValidatePolicy warns about when it
// carries no signatures). A raw policy is the documented validate-then-sign
// input and gets no warning (#9311).
func validatePolicyInput(ctx context.Context, pvo options.PolicyValidateOptions, policyBytes []byte, verifier cryptoutil.Verifier) (*policy.ValidationResult, error) {
	policyEnvelope, err := policy.LoadPolicy(ctx, pvo.PolicyFilePath, nil)
	if err != nil || len(policyEnvelope.Payload) == 0 {
		if pvo.RequireSigned {
			return nil, fmt.Errorf("--require-signed: the policy is not signed (not a DSSE envelope); sign it with `cilock sign -f %s -o policy.signed.json`", pvo.PolicyFilePath)
		}
		if pvo.PublicKeyPath != "" {
			return nil, fmt.Errorf("cannot verify signature on raw (non-DSSE) policy file - policy must be wrapped in DSSE envelope for signature verification")
		}
		result := policy.ValidateRawPolicy(ctx, policyBytes)
		warnExportedStepAttestations(policyBytes, result)
		return result, nil
	}
	if pvo.RequireSigned && len(policyEnvelope.Signatures) == 0 {
		return nil, fmt.Errorf("--require-signed: the DSSE envelope carries no signatures; sign it with `cilock sign -f policy.json -o policy.signed.json`")
	}
	result := policy.ValidatePolicy(ctx, policyEnvelope, verifier)
	warnExportedStepAttestations(policyEnvelope.Payload, result)
	return result, nil
}

// warnExportedStepAttestations warns about each step attestation an exporting
// attestor writes to its own envelope (testifysec/judge#15933). A warning,
// like the certConstraint lints: the policy is well formed, it only fails
// closed at verify.
func warnExportedStepAttestations(policyJSON []byte, result *policy.ValidationResult) {
	for _, e := range exportedStepAttestations(policyJSON) {
		result.Warnings = append(result.Warnings, e.warning())
	}
}

func outputJSON(out io.Writer, result *policy.ValidationResult) error {
	encoder := json.NewEncoder(actionsjson.NewWriter(out))
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		return fmt.Errorf("failed to encode JSON output: %w", err)
	}

	if !result.Valid {
		return fmt.Errorf("policy validation failed")
	}
	return nil
}

// placeholderNote is the one line an unsigned draft's platform placeholders
// get. It says what they are, who fills them, and that the draft is not the
// releasable policy, so an author neither chases them nor mistakes the pass
// for a release.
func placeholderNote(result *policy.ValidationResult) string {
	return fmt.Sprintf("  placeholders: %s are empty on purpose; the platform fills them when your human signs. "+
		"This draft is not signed and not releasable (--strict refuses it).", strings.Join(result.Placeholders, ", "))
}

func outputText(out io.Writer, result *policy.ValidationResult) error {
	if result.Valid {
		verdict := "Policy validation: PASSED"
		if len(result.Placeholders) > 0 {
			verdict += " (unsigned draft)"
		}
		_, _ = fmt.Fprintln(out, verdict)
		_, _ = fmt.Fprintf(out, "  signature: %s\n", result.Signature)
		if len(result.Placeholders) > 0 {
			_, _ = fmt.Fprintln(out, placeholderNote(result))
		}

		if len(result.Warnings) > 0 {
			_, _ = fmt.Fprintln(out)
			_, _ = fmt.Fprintln(out, "Warnings:")
			for i, warn := range result.Warnings {
				_, _ = fmt.Fprintf(out, "  %d. %s\n", i+1, warn)
			}
		}
		return nil
	}

	_, _ = fmt.Fprintln(out, "Policy validation: FAILED")
	_, _ = fmt.Fprintln(out)

	if len(result.Errors) > 0 {
		_, _ = fmt.Fprintln(out, "Validation errors:")
		for i, err := range result.Errors {
			_, _ = fmt.Fprintf(out, "  %d. %q\n", i+1, err)
		}
	}

	if len(result.Placeholders) > 0 {
		_, _ = fmt.Fprintln(out)
		_, _ = fmt.Fprintln(out, placeholderNote(result))
	}

	if len(result.Warnings) > 0 {
		_, _ = fmt.Fprintln(out)
		_, _ = fmt.Fprintln(out, "Warnings:")
		for i, warn := range result.Warnings {
			_, _ = fmt.Fprintf(out, "  %d. %q\n", i+1, warn)
		}
	}

	return fmt.Errorf("policy validation failed")
}
