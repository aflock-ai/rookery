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
	"fmt"
	"time"

	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// signerFulcioTokenFlag is the fulcio provider's literal-token flag, which the
// keyless paths also look up and fill.
const signerFulcioTokenFlag = "signer-fulcio-token" //nolint:gosec // G101 false positive: a flag name, not a credential.

// signerFulcioOIDCIssuerFlag is --signer-fulcio-oidc-issuer. Setting it is an
// explicit token source: the keyless exchange then fills no token.
const signerFulcioOIDCIssuerFlag = "signer-fulcio-oidc-issuer"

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

// DeprecatedAttestorNames maps an attestor's retired name to the name it is
// registered under now. The old name keeps working, on -a and as the
// --attestor-<old>-<option> spelling of every option, with a warning that names
// the new spelling and DeprecatedAttestorRemoval (#11397,
// docs/design/rename-secretscan-to-cred-leak.md 4.6). Empty it at the removal;
// TestSecretscanAliasTripwire (cli) fails once VERSION reaches it.
var DeprecatedAttestorNames = map[string]string{
	"secretscan": "cred-leak",
}

// DeprecatedAttestorRemoval is the release that removes the old names
// (docs/design/planned/rename-secretscan-l5-timing.md, decision C).
const DeprecatedAttestorRemoval = "cilock 6.0"

// DeprecatedAttestorNameWarning is the stderr line for -a <old>.
func DeprecatedAttestorNameWarning(oldName, newName string) string {
	return fmt.Sprintf("-a %s is deprecated and is removed in %s; use -a %s", oldName, DeprecatedAttestorRemoval, newName)
}

// ResolveDeprecatedAttestorNames rewrites each retired name in names to its
// current one and reports each retired name that appeared, once, in order.
// It never edits names in place: names may share a package default's array.
func ResolveDeprecatedAttestorNames(names []string) (resolved, used []string) {
	resolved = make([]string, 0, len(names))
	seen := map[string]bool{}
	for _, n := range names {
		if cur, ok := DeprecatedAttestorNames[n]; ok {
			if !seen[n] {
				seen[n] = true
				used = append(used, n)
			}
			n = cur
		}
		resolved = append(resolved, n)
	}
	return resolved, used
}

// addDeprecatedAttestorFlag registers --attestor-<old>-<option> as a hidden,
// deprecated flag sharing the Value of the current flag, so both spellings set
// the one option the attestor's setter reads. pflag prints the notice to
// stderr while the command line is parsed.
func addDeprecatedAttestorFlag(cmd *cobra.Command, prefix, regName, optName string) {
	if prefix != registry.AttestorFlagPrefix {
		return
	}
	cur := cmd.Flags().Lookup(registry.FlagName(prefix, regName, optName))
	if cur == nil {
		return
	}
	for oldName, newName := range DeprecatedAttestorNames {
		if newName != regName {
			continue
		}
		name := registry.FlagName(prefix, oldName, optName)
		if cmd.Flags().Lookup(name) != nil {
			continue
		}
		cmd.Flags().AddFlag(&pflag.Flag{
			Name:        name,
			Usage:       "deprecated: use --" + cur.Name,
			Value:       cur.Value,
			DefValue:    cur.DefValue,
			NoOptDefVal: cur.NoOptDefVal,
			Hidden:      true,
			Deprecated: fmt.Sprintf("use --%s; the %s spellings are removed in %s",
				cur.Name, oldName, DeprecatedAttestorRemoval),
		})
	}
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
		addDeprecatedAttestorFlag(cmd, prefix, regName, opt.Name())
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
