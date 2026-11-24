package attestation

import "sort"

// legacyAliases maps legacy predicate type URIs (witness.dev, witness.testifysec.com)
// to their current aflock.ai equivalents. This ensures old attestation JSON stored
// in Archivista can still be deserialized by rookery.
//
// NOTE: This must be called AFTER all attestors have registered via their init() functions.
// It is called from RegisterLegacyAliases() which should be invoked at startup.
var legacyAliases = map[string]string{ //nolint:gosec // G101: these are attestation type URIs, not credentials
	// Collection type
	"https://witness.testifysec.com/attestation-collection/v0.1": "https://aflock.ai/attestation-collection/v0.1",

	// Attestor predicate types (witness.dev → aflock.ai)
	"https://witness.dev/attestations/command-run/v0.1":     "https://aflock.ai/attestations/command-run/v0.1",
	"https://witness.dev/attestations/docker/v0.1":          "https://aflock.ai/attestations/docker/v0.1",
	"https://witness.dev/attestations/environment/v0.1":     "https://aflock.ai/attestations/environment/v0.1",
	"https://witness.dev/attestations/git/v0.1":             "https://aflock.ai/attestations/git/v0.1",
	"https://witness.dev/attestations/github/v0.1":          "https://aflock.ai/attestations/github/v0.1",
	"https://witness.dev/attestations/githubwebhook/v0.1":   "https://aflock.ai/attestations/githubwebhook/v0.1",
	"https://witness.dev/attestations/gitlab/v0.1":          "https://aflock.ai/attestations/gitlab/v0.1",
	"https://witness.dev/attestations/gcp-iit/v0.1":         "https://aflock.ai/attestations/gcp-iit/v0.1",
	"https://witness.dev/attestations/aws/v0.1":             "https://aflock.ai/attestations/aws/v0.1",
	"https://witness.dev/attestations/aws-codebuild/v0.1":   "https://aflock.ai/attestations/aws-codebuild/v0.1",
	"https://witness.dev/attestations/jenkins/v0.1":         "https://aflock.ai/attestations/jenkins/v0.1",
	"https://witness.dev/attestations/jwt/v0.1":             "https://aflock.ai/attestations/jwt/v0.1",
	"https://witness.dev/attestations/k8smanifest/v0.2":     "https://aflock.ai/attestations/k8smanifest/v0.2",
	"https://witness.dev/attestations/lockfiles/v0.1":       "https://aflock.ai/attestations/lockfiles/v0.1",
	"https://witness.dev/attestations/material/v0.1":        "https://aflock.ai/attestations/material/v0.1",
	"https://witness.dev/attestations/material/v0.3":        MaterialTypeV03,
	"https://witness.dev/attestations/maven/v0.1":           "https://aflock.ai/attestations/maven/v0.1",
	"https://witness.dev/attestations/oci/v0.1":             "https://aflock.ai/attestations/oci/v0.1",
	"https://witness.dev/attestations/omnitrail/v0.1":       "https://aflock.ai/attestations/omnitrail/v0.1",
	"https://witness.dev/attestations/product/v0.1":         "https://aflock.ai/attestations/product/v0.1",
	"https://witness.dev/attestations/product/v0.3":         "https://aflock.ai/attestations/product/v0.3",
	"https://witness.dev/attestations/sarif/v0.1":           "https://aflock.ai/attestations/sarif/v0.1",
	"https://witness.dev/attestations/sbom/v0.1":            "https://aflock.ai/attestations/sbom/v0.1",
	"https://witness.dev/attestations/secretscan/v0.1":      "https://aflock.ai/attestations/secretscan/v0.1",
	"https://witness.dev/attestations/system-packages/v0.1": "https://aflock.ai/attestations/system-packages/v0.1",
}

// reverseLegacyAliases maps current aflock.ai URIs back to their witness.dev equivalents.
var reverseLegacyAliases map[string]string

func init() {
	reverseLegacyAliases = make(map[string]string, len(legacyAliases))
	for legacy, current := range legacyAliases {
		reverseLegacyAliases[current] = legacy
	}
}

// renamedTypes maps a predicate type an attestor used to emit to the type it
// emits under its new name (#11397, docs/design/rename-secretscan-to-cred-leak.md
// section 4.2). Both sides are compared as whole strings: no prefix, origin,
// name or version rule. Exactly one entry; TestRenamedTypesIsExactlyOnePair
// pins it.
//
// The alias is permanent in the verifier: evidence and policies signed with
// the old type never change, so removing it would turn every pre-rename
// collection into a missing attestation.
var renamedTypes = map[string]string{ //nolint:gosec // G101: attestation type URIs, not credentials
	"https://aflock.ai/attestations/secretscan/v0.1": "https://aflock.ai/attestations/cred-leak/v0.1",
}

// supersededTypes pairs a predicate type with the type that carries the same
// document as a skeleton plus a companion (command-run/v0.3,
// docs/design/planned/command-run-trace-sidecar.md). Each reads as the other: a
// policy step written for the old type finds the new one, and the reverse, so
// every policy pinned before v0.3 existed keeps working on a large build.
//
// The step gate refuses a skeleton whose companion it cannot load before it
// matches types at all, so an unhydrated skeleton never satisfies the old pin.
// A verifier without this entry finds no old-typed attestation and refuses.
var supersededTypes = map[string]string{ //nolint:gosec // G101: attestation type URIs, not credentials
	"https://aflock.ai/attestations/command-run/v0.2": "https://aflock.ai/attestations/command-run/v0.3",
}

// upgradedTypes pairs a type's canonical spelling (old) with a newer version
// of it that a policy pinned to old accepts, ONE WAY: evidence of the new type
// answers a step naming any spelling of old, and evidence of old never
// answers a step naming the new type. cred-leak/v0.2 drops the secret prefix
// and the unkeyed digests that let a reader confirm a guessed secret (#14387,
// docs/design/planned/secretscan-finding-redaction.md sections 6 and 9).
// Pinning v0.2 is how an author asks for evidence that cannot confirm a
// secret, so admitting v0.1 under that pin would quietly undo it. Every
// in-tree reader of v0.1 reads only fields whose meaning v0.2 keeps, so
// stored v0.1 pins keep working on new scans.
//
// material/v0.4 is material/v0.3 plus signed read conflicts (#13477,
// docs/design/planned/trace-material-read-conflicts.md section 9). A v0.4 body
// whose conflicts list is non-empty never answers a v0.3 pin: the policy step
// gate refuses it there (policy.refuseConflictedUpgrade), because v0.3 Rego
// cannot see a disputed path the v0.4 leaves omit.
var upgradedTypes = map[string]string{ //nolint:gosec // G101: attestation type URIs, not credentials
	"https://aflock.ai/attestations/cred-leak/v0.1": "https://aflock.ai/attestations/cred-leak/v0.2",
	MaterialTypeV03: MaterialTypeV04,
}

// upgradedFrom returns the canonical old type that canonical upgrades, or "".
func upgradedFrom(canonical string) string {
	for old, next := range upgradedTypes {
		if next == canonical {
			return old
		}
	}
	return ""
}

// TypeClass returns the one key every type the verifier reads alongside uri
// shares: the canonical type, or for an upgraded type the canonical type it
// upgrades. Code that must notice two different bodies of one attestor in a
// collection groups by it, so a clean cred-leak/v0.2 body cannot hide a dirty
// secretscan/v0.1 body beside it.
func TypeClass(uri string) string {
	canonical := ResolveLegacyType(uri)
	if old := upgradedFrom(canonical); old != "" {
		return old
	}
	return canonical
}

// RenamedTypes returns a copy of the rename table (old type -> new type), for
// evaluators outside this package that keep their own copy and test it
// against this one (judge-api/pkg/pushpolicy, the Pushgate edge).
func RenamedTypes() map[string]string {
	out := make(map[string]string, len(renamedTypes))
	for k, v := range renamedTypes {
		out[k] = v
	}
	return out
}

// UpgradedTypes returns a copy of the one-way upgrade table (canonical old
// type -> newer type), for evaluators outside this package that keep their
// own copy and test it against this one (judge-api/pkg/pushpolicy, the
// Pushgate edge).
func UpgradedTypes() map[string]string {
	out := make(map[string]string, len(upgradedTypes))
	for k, v := range upgradedTypes {
		out[k] = v
	}
	return out
}

// ResolveLegacyType returns the canonical URI for a type: a witness.dev
// spelling resolves to its aflock.ai type, and a renamed type to its new
// name, each by at most one exact lookup. Any other type is returned as is.
// This is a pure lookup — no registration needed.
func ResolveLegacyType(uri string) string {
	if current, ok := legacyAliases[uri]; ok {
		uri = current
	}
	if renamed, ok := renamedTypes[uri]; ok {
		uri = renamed
	}
	return uri
}

// EquivalentTypes returns every type string the verifier reads as the same
// attestation type as uri, with uri first: uri itself, plus every spelling
// that ResolveLegacyType maps to the same canonical type. For a type outside
// both alias tables it is exactly {uri}. Callers that match or search stored
// type strings use it so that a policy and a collection naming different
// spellings of one type still meet, and no other type does.
func EquivalentTypes(uri string) []string {
	canonical := ResolveLegacyType(uri)
	members := map[string]struct{}{canonical: {}}
	for legacy := range legacyAliases {
		if ResolveLegacyType(legacy) == canonical {
			members[legacy] = struct{}{}
		}
	}
	for old := range renamedTypes {
		if ResolveLegacyType(old) == canonical {
			members[old] = struct{}{}
		}
	}
	delete(members, uri)
	rest := make([]string, 0, len(members))
	for m := range members {
		rest = append(rest, m)
	}
	sort.Strings(rest)
	for old, next := range supersededTypes {
		switch canonical {
		case old:
			rest = appendMissing(rest, uri, next)
		case next:
			rest = appendMissing(rest, uri, old)
		}
	}
	// An upgraded type reads as every spelling of the type it upgrades; the
	// reverse never holds (upgradedTypes).
	if old := upgradedFrom(canonical); old != "" {
		for _, member := range EquivalentTypes(old) {
			rest = appendMissing(rest, uri, member)
		}
	}
	sort.Strings(rest)
	out := make([]string, 0, 1+len(rest))
	out = append(out, uri)
	return append(out, rest...)
}

func appendMissing(list []string, uri, member string) []string {
	if member == uri {
		return list
	}
	for _, m := range list {
		if m == member {
			return list
		}
	}
	return append(list, member)
}

// LegacyAlternate returns the "other" form of a type URI. For witness.dev URIs
// it returns the aflock.ai equivalent, and vice versa. Returns empty string if
// no alternate exists.
func LegacyAlternate(uri string) string {
	if current, ok := legacyAliases[uri]; ok {
		return current
	}
	if legacy, ok := reverseLegacyAliases[uri]; ok {
		return legacy
	}
	return ""
}

// RenamedSpellings returns every spelling of uri when uri belongs to a renamed
// type's class (EquivalentTypes, uri first), and exactly {uri} otherwise.
// The cross-step Rego context keys each body under these, so a module that
// reads input.steps.<step>["<old type>"] still sees evidence signed under the
// new type: an undefined key there would make a deny rule silently pass. The
// witness.dev pairs are deliberately left as they are today.
func RenamedSpellings(uri string) []string {
	canonical := ResolveLegacyType(uri)
	for _, renamed := range renamedTypes {
		if renamed == canonical {
			return EquivalentTypes(uri)
		}
	}
	for old, next := range supersededTypes {
		if canonical == old || canonical == next {
			return EquivalentTypes(uri)
		}
	}
	if upgradedFrom(canonical) != "" {
		return EquivalentTypes(uri)
	}
	return []string{uri}
}

// ExpandRenamedTypes returns types with every spelling of each renamed type
// added (RenamedSpellings), in order and without duplicates. Other types,
// including the witness.dev pairs, pass through unchanged. It is for ANY-of
// type filters (an Archivista typeIn, an ent TypeIn): extra members of a class
// only widen the candidate set, and the policy step still decides. Never use
// it for an AND list.
//
// A type that upgradedTypes upgrades also fetches its upgrade: this runs from
// the policy's side, so a step naming v0.1 must see v0.2 rows, while a step
// naming v0.2 fetches no v0.1 row.
func ExpandRenamedTypes(types []string) []string {
	seen := make(map[string]struct{}, len(types))
	out := make([]string, 0, len(types))
	add := func(spelling string) {
		if _, ok := seen[spelling]; !ok {
			seen[spelling] = struct{}{}
			out = append(out, spelling)
		}
	}
	for _, t := range types {
		if upgradedFrom(ResolveLegacyType(t)) != "" {
			// RenamedSpellings of an upgraded type includes the old class
			// (evidence side); a filter naming it needs only itself.
			add(t)
			continue
		}
		for _, spelling := range RenamedSpellings(t) {
			add(spelling)
		}
		if next, ok := upgradedTypes[ResolveLegacyType(t)]; ok {
			add(next)
		}
	}
	return out
}

// RegisterLegacyAliases registers all known legacy predicate type URIs as aliases
// for their current equivalents. This must be called after all attestor plugins
// have been imported and registered via init().
func RegisterLegacyAliases() {
	for legacy, current := range legacyAliases {
		RegisterLegacyAlias(legacy, current)
	}
	// A renamed type's class can be registered under either spelling (the
	// attestor registers the old type until it flips to the new one), so
	// register every member to whichever member is registered. Without this
	// the witness.dev spelling would be dropped on the day the attestor stops
	// registering the old type.
	for old := range renamedTypes {
		class := EquivalentTypes(old)
		for _, member := range class {
			if entry, ok := attestationsByType[member]; ok {
				for _, other := range class {
					if _, has := attestationsByType[other]; !has {
						attestationsByType[other] = entry
					}
				}
				break
			}
		}
	}
}
