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

package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/invopop/jsonschema"
)

// contextCollection is hydratedCollection for the cross-step context of a step
// whose rego reads need: a trace skeleton nothing reads is not hydrated
// (omitUnreadTraces), the rest is resolved as hydratedCollection resolves it.
func (p PassedCollection) contextCollection(depStep string, need *stepsNeed) (attestation.Collection, error) {
	if need == nil || need.all {
		return p.hydratedCollection()
	}
	coll, err := p.signedCollection()
	if err != nil {
		return attestation.Collection{}, err
	}
	lookup := p.traceBodies()
	coll, err = omitUnreadTraces(coll, lookup, depStep, need)
	if err != nil {
		return attestation.Collection{}, fmt.Errorf("rehydrate %s: %w", p.Collection.Reference, err)
	}
	lazyDebugHydrate("contextCollection", p.Collection.Reference)
	hydrated, _, err := resolveTracesFor(coll, lookup)
	if err != nil {
		return attestation.Collection{}, fmt.Errorf("rehydrate %s: %w", p.Collection.Reference, err)
	}
	return hydrated, nil
}

// omitUnreadTraces replaces each trace skeleton in coll that the step's rego
// cannot read, and that no other body of its type could conflict with, by an
// unreadTrace of its hydrated type (#19083). The trace is most of a build's
// evidence; hydrating it only for collectionContextNeeded to drop it unread
// cost about twice its size per dependency collection.
//
// What the eager build decides is unchanged. The replacement carries the
// hydrated type, so the conflict count and kept are what hydration gives, and a
// skeleton whose companion the gate did not retain still fails the collection,
// with hydration's error. A retained companion was hydrated against this
// collection's skeletons at the gate (verifyTraces is the only producer of
// PassedCollection.traces); here it is held to its signed digest again
// (companionBound), which costs one hash instead of a hydration. The one input
// hydration refuses and this does not is a companion of the signed digest whose
// content disagrees with the skeleton's other claims; the gate hydrated that
// skeleton and refused it, so no passed collection carries one. A collection holding a skeleton whose hydrated type cannot be
// known without hydrating (not a TraceViewer) is hydrated whole, as before.
func omitUnreadTraces(coll attestation.Collection, lookup func(string) ([]byte, bool), depStep string, need *stepsNeed) (attestation.Collection, error) {
	types := make([]string, len(coll.Attestations))
	perKey := make(map[string]int, len(coll.Attestations))
	for i, att := range coll.Attestations {
		types[i] = att.Type
		if _, ok := att.Attestation.(attestation.TraceHydrator); ok {
			v, ok := att.Attestation.(attestation.TraceViewer)
			if !ok {
				// Its hydrated type is unknown until it is hydrated, so the
				// conflict count cannot be trusted: hydrate the whole collection.
				return coll, nil
			}
			types[i] = v.HydratedType()
		}
		perKey[conflictKey(types[i])]++
	}
	var out []attestation.CollectionAttestation
	for i, att := range coll.Attestations {
		h, isTrace := att.Attestation.(attestation.TraceHydrator)
		_, isViewer := att.Attestation.(attestation.TraceViewer)
		if !isTrace || !isViewer || attestorWanted(types[i], depStep, need) || perKey[conflictKey(types[i])] != 1 {
			continue
		}
		if err := companionBound(att.Type, h.TraceDigest(), lookup); err != nil {
			return attestation.Collection{}, err
		}
		if out == nil {
			out = append([]attestation.CollectionAttestation(nil), coll.Attestations...)
		}
		out[i].Type, out[i].Attestation = types[i], unreadTrace{attType: types[i]}
	}
	if out != nil {
		coll.Attestations = out
	}
	return coll, nil
}

// companionBound is the part of hydration an unread trace still owes: its
// companion is among the retained ones and its bytes are the ones the skeleton
// signed (sha256). Hashing reads the companion once and allocates nothing.
func companionBound(attType, digest string, lookup func(string) ([]byte, bool)) error {
	var body []byte
	found := false
	if lookup != nil {
		body, found = lookup(digest)
	}
	if !found {
		return fmt.Errorf("%s: %w: no companion with digest %s among the loaded envelopes", attType, attestation.ErrTraceNotResolved, digest)
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != digest {
		return fmt.Errorf("%s: %w: the companion's bytes do not hash to the signed digest %s", attType, attestation.ErrTraceMismatch, digest)
	}
	return nil
}

// unreadTrace stands in for a hydrated trace the step's rego cannot read. It
// never reaches input.steps: collectionContextNeeded neither marshals nor keeps
// an unread body that has nothing to conflict with.
type unreadTrace struct{ attType string }

func (u unreadTrace) Name() string                                 { return "unread-trace" }
func (u unreadTrace) Type() string                                 { return u.attType }
func (u unreadTrace) RunType() attestation.RunType                 { return "" }
func (u unreadTrace) Attest(*attestation.AttestationContext) error { return nil }
func (u unreadTrace) Schema() *jsonschema.Schema                   { return nil }
