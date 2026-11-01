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

// Package exportedtypes says which predicate types leave the step collection
// for an envelope of their own (attestation.Exporter). A policy step can never
// be satisfied by such a type: the verifier reads it only as an external
// attestation (testifysec/judge#15933).
package exportedtypes

import (
	"fmt"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/registry"
)

// Kind is how an attestor's statement leaves the collection.
type Kind int

const (
	Never Kind = iota
	// May: only when the attestor's "export" option is set
	// (--attestor-<name>-export), as sbom, slsa, link and steampipe allow.
	May
	// Always: Export() is true on a default instance (structured-data).
	Always
)

// Types maps every predicate type an exporting attestor registered under to
// how it exports. It reads the registry, so it covers exactly the attestors
// the running binary carries.
func Types() map[string]Kind {
	kinds := map[string]Kind{}
	for _, entry := range attestation.RegistrationEntries() {
		kind := kindOf(entry)
		if kind == Never {
			continue
		}
		for _, typ := range attestation.RegisteredTypes(entry.Name) {
			kinds[typ] = kind
		}
	}
	return kinds
}

func kindOf(entry registry.Entry[attestation.Attestor]) Kind {
	if a, err := attestation.GetAttestor(entry.Name); err == nil {
		if e, ok := a.(attestation.Exporter); ok && e.Export() {
			return Always
		}
	}
	for _, opt := range entry.Options {
		if opt.Name() == "export" {
			return May
		}
	}
	return Never
}

// Lookup finds typ in kinds under every spelling of it, so a legacy alias in
// a policy is still recognised.
func Lookup(kinds map[string]Kind, typ string) Kind {
	for _, t := range attestation.EquivalentTypes(typ) {
		if k := kinds[t]; k != Never {
			return k
		}
	}
	return Never
}

// Fix is the one fix line validate and verify both print for typ.
func Fix(typ string, kind Kind) string {
	declare := fmt.Sprintf("Declare it under externalAttestations (name, predicateType %q, functionaries, regopolicies; rego input is the predicate itself) "+
		"and pass the exported envelope (<outfile>-<attestor>.json) to cilock verify with -a.", typ)
	if kind == May {
		// Without the export flag the predicate stays in the collection, so
		// a step requiring it is valid for those runs.
		return fmt.Sprintf("%s may be exported to its own envelope (when its attestor runs with --attestor-<name>-export): "+
			"an exported run moves it out of the step's collection, an unexported run leaves it in. "+
			"If the step's runs export it, %s Otherwise requiring it in the step is right; use externalAttestations only when export is enabled.", typ, declare)
	}
	return fmt.Sprintf("%s is always exported to its own envelope, never into the step's collection, so a step cannot require it. %s", typ, declare)
}
