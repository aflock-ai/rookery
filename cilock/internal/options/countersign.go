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

package options

import "github.com/spf13/cobra"

// CountersignFlag is the opt-in for signing one envelope with more than one
// signer. Without it cilock keeps the rule it has always had: exactly one
// signer, and an explicit --signer-* key replaces the platform keyless
// identity a login or CI job would otherwise supply (#6028). The flag exists
// because that replacement is silent: turning on "every signer signs" by
// default would make a logged-in `cilock sign -k key.pem` start signing as the
// operator too, an identity they never asked to put on the envelope.
const CountersignFlag = "countersign"

const countersignUsage = "Sign the envelope with every configured signer instead of exactly one. " +
	"With --platform-url and a login or CI identity, the platform keyless certificate signs and each " +
	"--signer-* key (for example -k/--signer-file-key-path) adds its own countersignature; two --signer-* " +
	"providers both sign as well. Every signature gets its own timestamps. Fails if fewer than two signers resolve."

// AddCountersignFlag registers --countersign on cmd.
func AddCountersignFlag(cmd *cobra.Command, dst *bool) {
	cmd.Flags().BoolVar(dst, CountersignFlag, false, countersignUsage)
}

// countersignRequested reports whether --countersign is set on cmd. It reads
// the flag by name so the shared keyless helpers work for every command that
// registers it, and are false for the ones that do not.
func countersignRequested(cmd *cobra.Command) bool {
	f := cmd.Flags().Lookup(CountersignFlag)
	return f != nil && f.Value.String() == "true"
}

// localSignerReplacesKeyless reports whether an explicit non-fulcio signer
// stands the platform keyless identity down. That is the default precedence
// (#6028); --countersign keeps both.
func localSignerReplacesKeyless(cmd *cobra.Command) bool {
	return nonFulcioSignerSelected(cmd) && !countersignRequested(cmd)
}
