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
