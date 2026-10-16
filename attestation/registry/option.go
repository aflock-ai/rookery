// Copyright 2023 The Witness Contributors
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

package registry

import (
	"fmt"
	"time"
)

type Configurer interface {
	Description() string
	Name() string
	SetPrefix(string)
}

// AttestorFlagPrefix is the namespace a CLI gives an attestor's config options
// when it turns them into command-line flags.
const AttestorFlagPrefix = "attestor"

// FlagName returns the command-line flag name a CLI registers for entity
// entityName's option optionName under prefix — e.g.
// ("attestor", "product", "exclude-glob") -> "attestor-product-exclude-glob".
//
// It exists so there is exactly ONE spelling of this rule. An option's
// registered Name() is the INTERNAL name; the parser only ever sees the
// namespaced one, and code that prints a flag name for the operator to paste
// must print the namespaced one. #9230 is what happens otherwise: the product
// attestor's overflow remediation offered `--exclude-glob`, the same run's
// parser rejected it as an unknown flag, and the operator paid a full gate
// cycle to find out.
func FlagName(prefix, entityName, optionName string) string {
	return fmt.Sprintf("%s-%s-%s", prefix, entityName, optionName)
}

// AttestorFlagName returns the command-line flag an attestor's config option is
// registered under. Attestors building remediation text should call this rather
// than typing the flag, so the text cannot drift from the parser.
func AttestorFlagName(attestorName, optionName string) string {
	return FlagName(AttestorFlagPrefix, attestorName, optionName)
}

type Option interface {
	int | string | []string | bool | time.Duration
}

type ConfigOption[T any, TOption Option] struct {
	name        string
	prefix      string
	description string
	defaultVal  TOption
	setter      func(T, TOption) (T, error)
	// verbatim marks a []string option whose every flag occurrence is one
	// value, byte for byte (pflag StringArray). Without it the CLI binds
	// StringSlice, which reads each occurrence as a CSV record.
	verbatim bool
}

func (co *ConfigOption[T, TOption]) Name() string {
	if len(co.prefix) == 0 {
		return co.name
	}

	return fmt.Sprintf("%v-%v", co.prefix, co.name)
}

func (co *ConfigOption[T, TOption]) SetPrefix(prefix string) {
	co.prefix = prefix
}

func (co *ConfigOption[T, TOption]) DefaultVal() TOption {
	return co.defaultVal
}

func (co *ConfigOption[T, TOption]) Description() string {
	return co.description
}

func (co *ConfigOption[T, TOption]) Setter() func(T, TOption) (T, error) {
	return co.setter
}

// Verbatim reports whether a []string option takes each flag occurrence as
// one value, unsplit (StringArrayConfigOption). False for every other option.
func (co *ConfigOption[T, TOption]) Verbatim() bool {
	return co.verbatim
}

func IntConfigOption[T any](name, description string, defaultVal int, setter func(T, int) (T, error)) *ConfigOption[T, int] {
	return &ConfigOption[T, int]{
		name:        name,
		description: description,
		defaultVal:  defaultVal,
		setter:      setter,
	}
}

func StringConfigOption[T any](name, description string, defaultVal string, setter func(T, string) (T, error)) *ConfigOption[T, string] {
	return &ConfigOption[T, string]{
		name:        name,
		description: description,
		defaultVal:  defaultVal,
		setter:      setter,
	}
}

func StringSliceConfigOption[T any](name, description string, defaultVal []string, setter func(T, []string) (T, error)) *ConfigOption[T, []string] {
	return &ConfigOption[T, []string]{
		name:        name,
		description: description,
		defaultVal:  defaultVal,
		setter:      setter,
	}
}

// StringArrayConfigOption is a []string option whose values are taken
// verbatim: each occurrence of the flag is one element, and a comma or a
// double quote in it is a byte of the value. StringSliceConfigOption splits
// every occurrence as CSV, so an exact-match option such as command-run's
// keep-arg could never hold "-Dmodules=a,b" (docs/design/commandrun-keep-arg.md,
// "Multi-value parsing").
func StringArrayConfigOption[T any](name, description string, defaultVal []string, setter func(T, []string) (T, error)) *ConfigOption[T, []string] {
	o := StringSliceConfigOption(name, description, defaultVal, setter)
	o.verbatim = true
	return o
}

func BoolConfigOption[T any](name, description string, defaultVal bool, setter func(T, bool) (T, error)) *ConfigOption[T, bool] {
	return &ConfigOption[T, bool]{
		name:        name,
		description: description,
		defaultVal:  defaultVal,
		setter:      setter,
	}
}

func DurationConfigOption[T any](name, description string, defaultVal time.Duration, setter func(T, time.Duration) (T, error)) *ConfigOption[T, time.Duration] {
	return &ConfigOption[T, time.Duration]{
		name:        name,
		description: description,
		defaultVal:  defaultVal,
		setter:      setter,
	}
}
