// Copyright 2021 The Witness Contributors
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

package attestation

import (
	"fmt"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/invopop/jsonschema"
)

var (
	attestorRegistry   = registry.New[Attestor]()
	attestationsByType = map[string]registry.Entry[Attestor]{}
	// typesByName is the predicate types each attestor registered itself
	// under, by attestor name. Legacy aliases are deliberately absent: they
	// are decode spellings (RegisterLegacyAlias), not types the attestor names.
	typesByName = map[string][]string{}
)

type Attestor interface {
	Name() string
	Type() string
	RunType() RunType
	Attest(ctx *AttestationContext) error
	Schema() *jsonschema.Schema
}

// Subjecter allows attestors to expose bits of information that will be added to
// the in-toto statement as subjects. External services such as Rekor and Archivista
// use in-toto subjects as indexes back to attestations.
type Subjecter interface {
	Subjects() map[string]cryptoutil.DigestSet
}

// Materialer allows attestors to communicate about materials that were observed
// while the attestor executed. For example the material attestor records the hashes
// of all files before a command is run.
type Materialer interface {
	Materials() map[string]cryptoutil.DigestSet
}

// Producer allows attestors to communicate that some product was created while the
// attestor executed. For example the product attestor runs after a command run and
// finds files that did not exist in the working directory prior to the command's
// execution.
type Producer interface {
	Products() map[string]Product
}

// Exporter allows attestors to export their attestations for separation from the collection.
type Exporter interface {
	Export() bool
	Subjects() map[string]cryptoutil.DigestSet
}

// MultiExporter allows attestors to export multiple attestations, one for each item.
// This is useful for attestors that want to create individual attestations for each
// file or artifact they process, or to export subsets of data separately.
// Attestors implementing MultiExporter should also implement Exporter if they want
// to control whether they are included in the attestation collection.
// The returned attestors should be fully initialized and ready to have their
// Type(), Name(), and Subjecter.Subjects() methods called.
type MultiExporter interface {
	ExportedAttestations() []Attestor
}

// CompanionExporter is implemented by attestors that stay IN the collection and
// ALSO emit separate companion envelopes.
//
// This is the distinction from Exporter/MultiExporter, both of which mean "take
// me out of the collection and sign me on my own". A companion is a second home
// for bulky proof material whose parent's claim must remain in the collection —
// the material attestor's detached leaf manifest is the motivating case: the
// Merkle ROOT stays in the collection where every consumer expects it, while
// the leaves move to an object that is fetched only when something actually
// needs to walk them.
//
// Two rules the workflow enforces for companions, both deliberate:
//
//   - The parent is NOT excluded from the collection (see the collection filter
//     in workflow.run, which skips only Exporter/MultiExporter).
//   - A companion is signed with its OWN subjects only, never merged with the
//     collection's parent subjects. Exported sidecars inherit parent subjects so
//     that `cilock verify -s <commit>` can find them; a companion must NOT be
//     findable that way. Inheriting the commit subject would make every
//     companion a hit on a commit-keyed lookup and consume the small number of
//     envelope-examination slots the push gate spends per sha — which is the
//     opposite of the reason the companion exists.
//
// Companion results are appended before the collection result, so a consumer
// storing results in order stores the companion first and a failed companion
// store aborts before the envelope that references it is ever stored.
type CompanionExporter interface {
	Companions() []Attestor
}

// CompanionTyper is the STATIC half of CompanionExporter: the predicate types
// Companions() may emit, answerable from a freshly constructed instance with
// no run behind it. Companions() answers only after Attest and only when the
// producer opted in, so it cannot feed a catalog; this can. The attestor
// catalog (presets/all/internal/catalog) introspects it the same way it reads
// Type(), and a detector.yaml contract's `companions` claim is cross-checked
// against it. Every CompanionExporter must implement it — the catalog test
// enforces that — so a companion envelope is never evidence the catalog
// cannot describe.
type CompanionTyper interface {
	CompanionTypes() []string
}

// SigningGuard is implemented by an attestor whose measurement can go stale
// between Attest and signing. The git attestor reads HEAD before the wrapped
// command runs, and the command can move it; signing then binds the tests to a
// commit whose tree was never tested (testifysec/judge#9359).
//
// The workflow calls CheckBeforeSigning on every attestor whose evidence is
// recordable (no error, or a DetectionError; EvidenceIsRecordable), after all
// attestors have run and before ANY envelope is signed. A non-nil error
// refuses the whole run: no collection, no sidecar. The cred-leak attestor
// guards the names the run would sign (testifysec/judge#25645).
type SigningGuard interface {
	CheckBeforeSigning() error
}

// SizeReducer is implemented by an attestor that can record a bounded form of
// its evidence when the statement carrying it would otherwise be refused by the
// signing size limit (workflow.RunWithMaxStatementBytes). command-run is the
// one implementer: it cuts an oversized stdout/stderr to a head and a tail and
// states what it dropped in the predicate (testifysec/judge#9380).
//
// The workflow calls ReduceForSize only after a statement has been measured
// over the limit, once, and re-measures afterwards: a statement that still does
// not fit is refused exactly as before. A statement that fits never reaches it,
// so the reduced form appears only where the alternative was no attestation at
// all. ReduceForSize reports whether it changed anything; the reduced predicate
// must say inside itself what was dropped, never leave it to be inferred.
type SizeReducer interface {
	ReduceForSize() bool
}

// SizeDetacher is implemented by an attestor that can move its bulk out of the
// statement into a signed companion (it must also be a CompanionExporter),
// bound to the predicate by digest, losing nothing. command-run moves its
// process trace; product moves its per-file leaves into its inventory.
//
// The workflow asks only when the collection statement it is about to sign is
// over the signing size limit, once, BEFORE companions are signed, so the
// companion an attestor creates here is signed and stored ahead of the
// collection that references it. DetachForSize returns a short name for what
// moved (for the operator) and whether anything did.
type SizeDetacher interface {
	DetachForSize() (moved string, ok bool)
}

// BackReffer allows attestors to indicate which of their subjects are good candidates
// to find related attestations.  For example the git attestor's commit hash subject
// is a good candidate to find all attestation collections that also refer to a specific
// git commit.
type BackReffer interface {
	BackRefs() map[string]cryptoutil.DigestSet
}

type ErrAttestationNotFound string

func (e ErrAttestationNotFound) Error() string {
	return fmt.Sprintf("attestation not found: %v", string(e))
}

type ErrAttestorNotFound string

func (e ErrAttestorNotFound) Error() string {
	return fmt.Sprintf("attestor not found: %v", string(e))
}

func registerAttestor(name string, factoryFunc registry.FactoryFunc[Attestor], opts ...registry.Configurer) registry.Entry[Attestor] {
	if factoryFunc == nil {
		panic("nil attestation factory")
	}
	if _, exists := attestorRegistry.Entry(name); exists {
		log.Warnf("replacing attestation registration %q", name)
	}
	return attestorRegistry.Register(name, factoryFunc, opts...)
}

// Registration preserves name replacement; execution uses each instance's RunType.
func RegisterAttestation(name, predicateType string, _ RunType, factoryFunc registry.FactoryFunc[Attestor], opts ...registry.Configurer) {
	registrationEntry := registerAttestor(name, factoryFunc, opts...)
	attestationsByType[predicateType] = registrationEntry
	typesByName[name] = []string{predicateType}
}

func RegisterAttestationWithTypes(name string, predicateTypes []string, _ RunType, factoryFunc registry.FactoryFunc[Attestor], opts ...registry.Configurer) {
	registrationEntry := registerAttestor(name, factoryFunc, opts...)
	for _, predicateType := range predicateTypes {
		attestationsByType[predicateType] = registrationEntry
	}
	typesByName[name] = append([]string(nil), predicateTypes...)
}

// RegisteredTypes returns the predicate types the named attestor registered
// itself under, in registration order, or nil for an unknown name. Type() on a
// fresh instance answers only one of them: an attestor that registers several
// (github-action v0.2 and v0.1, sbom's selector type plus SPDX and CycloneDX)
// picks one from what it recorded, so anything describing an attestor's types
// reads this. Legacy alias spellings are not included.
func RegisteredTypes(name string) []string {
	types, ok := typesByName[name]
	if !ok {
		return nil
	}
	return append([]string(nil), types...)
}

func FactoryByType(uri string) (registry.FactoryFunc[Attestor], bool) {
	registrationEntry, ok := attestationsByType[uri]
	if !ok {
		// Every spelling of the type (a witness.dev alias, a renamed type):
		// decoding then works whichever spelling the attestor registers.
		for _, member := range EquivalentTypes(uri)[1:] {
			if registrationEntry, ok = attestationsByType[member]; ok {
				break
			}
		}
	}
	return registrationEntry.Factory, ok
}

func FactoryByName(name string) (registry.FactoryFunc[Attestor], bool) {
	registrationEntry, ok := attestorRegistry.Entry(name)
	return registrationEntry.Factory, ok
}

func GetAttestor(nameOrType string) (Attestor, error) {
	attestors, err := GetAttestors([]string{nameOrType})
	if err != nil {
		return nil, err
	}

	if len(attestors) == 0 {
		return nil, ErrAttestorNotFound(nameOrType)
	}

	return attestors[0], nil
}

// Deprecated: use GetAttestors instead
func Attestors(nameOrTypes []string) ([]Attestor, error) {
	return GetAttestors(nameOrTypes)
}

func GetAttestors(nameOrTypes []string) ([]Attestor, error) {
	attestors := make([]Attestor, 0)
	for _, nameOrType := range nameOrTypes {
		factory, ok := FactoryByName(nameOrType)
		if !ok {
			factory, ok = FactoryByType(nameOrType)
			if !ok {
				return nil, ErrAttestorNotFound(nameOrType)
			}
		}

		attestor := factory()
		opts := AttestorOptions(nameOrType)
		attestor, err := attestorRegistry.SetDefaultVals(attestor, opts)
		if err != nil {
			return nil, err
		}

		attestors = append(attestors, attestor)
	}

	return attestors, nil
}

func AttestorOptions(nameOrType string) []registry.Configurer {
	entry, ok := attestorRegistry.Entry(nameOrType)
	if !ok {
		entry = attestationsByType[nameOrType]
	}

	return entry.Options
}

func RegistrationEntries() []registry.Entry[Attestor] {
	return attestorRegistry.AllEntries()
}

// ApplyAttestorOptions applies a map of attestor-specific option values to an
// already-constructed attestor via the SAME registered config-option setters
// the CLI flags use. Keys are bare option names (e.g. "plugin", "sql",
// "export"); values are coerced to the option's declared type. Unknown keys
// and type mismatches return an error so a malformed fixture/recipe fails
// loudly rather than silently producing empty evidence.
//
// This lets callers that build attestors by name — the testkit catalog harness,
// recipe drivers — drive options the bare factory can't express, WITHOUT
// importing each plugin package (no coupling, no import cycle). It is the
// programmatic sibling of the cobra flag wiring in cilock/internal/options.
func ApplyAttestorOptions(nameOrType string, attestor Attestor, values map[string]any) (Attestor, error) { //nolint:gocognit // option-dispatch over recipe drivers; the branchiness is the dispatch table itself, not hidden logic, and it sits just over the threshold.
	if len(values) == 0 {
		return attestor, nil
	}
	opts := AttestorOptions(nameOrType)
	byName := make(map[string]registry.Configurer, len(opts))
	for _, opt := range opts {
		byName[opt.Name()] = opt
	}
	result := attestor
	for key, raw := range values {
		opt, ok := byName[key]
		if !ok {
			return attestor, fmt.Errorf("attestor %q: unknown option %q", nameOrType, key)
		}
		var err error
		switch o := opt.(type) {
		case *registry.ConfigOption[Attestor, string]:
			v, ok := raw.(string)
			if !ok {
				return attestor, fmt.Errorf("attestor %q option %q: want string, got %T", nameOrType, key, raw)
			}
			result, err = o.Setter()(result, v)
		case *registry.ConfigOption[Attestor, bool]:
			v, ok := raw.(bool)
			if !ok {
				return attestor, fmt.Errorf("attestor %q option %q: want bool, got %T", nameOrType, key, raw)
			}
			result, err = o.Setter()(result, v)
		case *registry.ConfigOption[Attestor, int]:
			v, ok := toInt(raw)
			if !ok {
				return attestor, fmt.Errorf("attestor %q option %q: want int, got %T", nameOrType, key, raw)
			}
			result, err = o.Setter()(result, v)
		case *registry.ConfigOption[Attestor, []string]:
			v, ok := toStringSlice(raw)
			if !ok {
				return attestor, fmt.Errorf("attestor %q option %q: want []string, got %T", nameOrType, key, raw)
			}
			result, err = o.Setter()(result, v)
		default:
			return attestor, fmt.Errorf("attestor %q option %q: unsupported option type %T", nameOrType, key, opt)
		}
		if err != nil {
			return attestor, fmt.Errorf("attestor %q option %q: %w", nameOrType, key, err)
		}
	}
	return result, nil
}

// toInt coerces a YAML/JSON-decoded scalar (int, int64, float64) to int.
func toInt(raw any) (int, bool) {
	switch v := raw.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	}
	return 0, false
}

// toStringSlice coerces a []string or a []any-of-strings (the shape a YAML
// sequence decodes to) into []string.
func toStringSlice(raw any) ([]string, bool) {
	switch v := raw.(type) {
	case []string:
		return v, true
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

// RegisterLegacyAlias registers an additional predicate type URI that maps to
// the same factory as an existing type. This allows old attestation JSON using
// legacy URIs (e.g. witness.dev, witness.testifysec.com) to be deserialized
// using the current attestor implementation.
func RegisterLegacyAlias(legacyType, currentType string) {
	entry, ok := attestationsByType[currentType]
	if !ok {
		return
	}
	attestationsByType[legacyType] = entry
}
