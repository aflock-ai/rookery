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
	"time"

	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/spf13/cobra"
)

// signerFulcioTokenFlag is the fulcio provider's literal-token flag, which the
// keyless paths also look up and fill.
const signerFulcioTokenFlag = "signer-fulcio-token" //nolint:gosec // G101 false positive: a flag name, not a credential.

// LiteralSecretFlags is every registry flag that takes a secret as its literal
// value, mapped to the deprecation notice naming the safe way to pass it
// (#14210). A flag value is readable by any local user through ps and
// /proc/<pid>/cmdline, and lands in shell history and CI logs.
//
// Each flag keeps working as a deprecated, hidden alias. pflag prints
// "Flag --<name> has been deprecated, <notice>" while the command line is
// parsed, so the warning reaches stderr before any command hook runs and before
// the value is sent anywhere. It names the flag only, never its value. A Set
// the code makes itself after parsing (the keyless path fills
// --signer-fulcio-token) writes to cobra's flag-error buffer, which is printed
// only during parsing, so it does not warn.
//
// TestEverySecretFlagIsDeprecatedOrExempt (cli) holds every secret-named flag
// on the surface to this list or a reviewed exemption.
var LiteralSecretFlags = map[string]string{
	"signer-file-key-passphrase": "a literal passphrase is visible to ps and shell history; " +
		"pass --signer-file-key-passphrase-path FILE (or /dev/fd/N) instead",
	signerFulcioTokenFlag: "a literal token is visible to ps and shell history; " +
		"pass --signer-fulcio-token-path FILE (or /dev/fd/N) instead",
	"attestor-github-review-token": "a literal token is visible to ps and shell history; " +
		"set GH_TOKEN or GITHUB_TOKEN, or sign in with `gh auth login`, instead",
}

type Interface interface {
	AddFlags(cmd *cobra.Command)
}

func addFlags[T any](prefix string, regName string, options []registry.Configurer, optSettersMap map[string][]func(T) (T, error), cmd *cobra.Command) map[string][]func(T) (T, error) {
	for _, opt := range options {
		// registry.FlagName is the ONE spelling of this rule. Attestors that
		// print a flag name for the operator to paste call it too, so the
		// message and the parser cannot disagree the way they did in #9230.
		name := registry.FlagName(prefix, regName, opt.Name())
		switch optT := opt.(type) {
		case *registry.ConfigOption[T, int]:
			{
				val := cmd.Flags().Int(name, optT.DefaultVal(), opt.Description())
				optSettersMap[regName] = append(optSettersMap[regName], func(a T) (T, error) {
					return optT.Setter()(a, *val)
				})
			}

		case *registry.ConfigOption[T, string]:
			{
				// Maintain backward compatibility with the old "-k" flag for
				// signer-file-key-path ONLY if -k is not already taken by a
				// command-specific flag (e.g. verify's --publickey also uses
				// -k, and panics on re-register). Fall back to the long form
				// when the shorthand is unavailable — the long flag is always
				// registered and still functions.
				var val *string
				if name == "signer-file-key-path" && cmd.Flags().ShorthandLookup("k") == nil {
					val = cmd.Flags().StringP(name, "k", optT.DefaultVal(), optT.Description())
				} else {
					val = cmd.Flags().String(name, optT.DefaultVal(), opt.Description())
				}

				if notice, ok := LiteralSecretFlags[name]; ok {
					_ = cmd.Flags().MarkDeprecated(name, notice)
				}

				optSettersMap[regName] = append(optSettersMap[regName], func(a T) (T, error) {
					return optT.Setter()(a, *val)
				})
			}

		case *registry.ConfigOption[T, []string]:
			{
				// A verbatim option takes each occurrence whole; StringSlice
				// would split "-Dmodules=a,b" as CSV.
				bind := cmd.Flags().StringSlice
				if optT.Verbatim() {
					bind = cmd.Flags().StringArray
				}
				val := bind(name, optT.DefaultVal(), opt.Description())
				optSettersMap[regName] = append(optSettersMap[regName], func(a T) (T, error) {
					return optT.Setter()(a, *val)
				})
			}

		case *registry.ConfigOption[T, bool]:
			{
				val := cmd.Flags().Bool(name, optT.DefaultVal(), opt.Description())
				optSettersMap[regName] = append(optSettersMap[regName], func(a T) (T, error) {
					return optT.Setter()(a, *val)
				})
			}

		case *registry.ConfigOption[T, time.Duration]:
			{
				val := cmd.Flags().Duration(name, optT.DefaultVal(), opt.Description())
				optSettersMap[regName] = append(optSettersMap[regName], func(a T) (T, error) {
					return optT.Setter()(a, *val)
				})
			}

		default:
			log.Debugf("unrecognized attestor option type: %T", optT)
		}
	}

	return optSettersMap
}

func addFlagsFromRegistry[T any](prefix string, registrationEntries []registry.Entry[T], cmd *cobra.Command) map[string][]func(T) (T, error) {
	optSettersByName := make(map[string][]func(T) (T, error))

	for _, registration := range registrationEntries {
		addFlags(prefix, registration.Name, registration.Options, optSettersByName, cmd)
	}

	return optSettersByName
}
