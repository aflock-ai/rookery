// Copyright 2026 The Witness Contributors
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

// Package algpolicy decides whether a signature algorithm may be trusted:
// the AlgorithmPolicy of docs/design/planned/crypto-agility.md §3.2 (#24617).
//
// It implements the algorithm part of `accept` in the Lean model
// (formal/crypto-agility/CryptoAgility/Model.lean); vectors the model
// generates replay it (#24617 follow-up). The byte checks are the
// caller's: Decide assumes the envelope's signature verified under the
// trusted key's declared algorithm, and that each countersignature passed to
// it covers the envelope exactly as stored and verified under its key.
//
// The package refuses nothing by itself. A caller in observe mode records a
// refusal and accepts anyway (crypto-agility D-3); enforcement is a separate
// switch the caller owns.
package algpolicy

import (
	"slices"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// Entry is what a decision reads from the algorithm registry.
type Entry struct {
	ID          string
	Family      string
	QuantumSafe bool
	// Components names the two component ids of a composite (both must
	// verify); empty for a primitive. Any other length never verifies.
	Components []string
}

// Registry looks up an entry by id. The first match wins.
type Registry interface {
	Lookup(id string) (Entry, bool)
}

type cryptoutilRegistry struct{}

func (cryptoutilRegistry) Lookup(id string) (Entry, bool) {
	a, ok := cryptoutil.LookupAlgorithm(id)
	if !ok {
		return Entry{}, false
	}
	return Entry{ID: a.ID, Family: a.Family, QuantumSafe: a.QuantumSafe}, true
}

// Algorithms is the rookery registry (cryptoutil.LookupAlgorithm).
var Algorithms Registry = cryptoutilRegistry{}

// Policy is an algorithm policy layer. The platform default is narrowed by a
// tenant's and then a witness policy's layer (Effective); a layer can only
// remove.
type Policy struct {
	// Allowed lists the registry ids the layer admits. nil restricts
	// nothing; an empty, non-nil list admits nothing.
	Allowed []string
	// MinRSABits is the smallest RSA modulus admitted, for an RSA key or a
	// composite with an RSA component.
	MinRSABits int
	// RetireAfter maps an id to the time from which a signature under it
	// verifies only when a countersignature made before that time, by a key
	// whose algorithm is live now, carries it (the countersign rule, #24617).
	RetireAfter map[string]time.Time
	// RetiringSince marks an id as retiring from a date, before any cutoff
	// is set. It is a notice only: no decision reads it.
	RetiringSince map[string]time.Time
}

// Key is a trusted key as a decision sees it: its declared (or, until every
// policy declares one, inferred) registry id, and its modulus size if RSA.
type Key struct {
	Algorithm string
	RSABits   int
}

// Countersig is a countersignature the caller has verified: it covers the
// envelope exactly as stored and its signature checks under Key.
type Countersig struct {
	// CreatedAt is the time the countersign record states, the
	// Archivista created_at of the stored envelope.
	CreatedAt time.Time
	Key       Key
}

// Refusal reasons a Decision names.
const (
	ReasonUnregistered   = "unregistered-algorithm"
	ReasonNotAllowed     = "algorithm-not-allowed"
	ReasonBelowRSAFloor  = "rsa-below-floor"
	ReasonBadComposite   = "composite-component-invalid"
	ReasonRetired        = "algorithm-retired"
	ReasonRetiredNoCover = "algorithm-retired-no-countersignature"
)

// Decision is the verdict on one trusted key.
type Decision struct {
	Accept bool
	// Live is true when the key's algorithm is not retired at the decision
	// time. An accepted, not live decision was carried by a countersignature.
	Live bool
	// Retiring is true when the policy marks the algorithm retiring from a
	// date at or before the decision time.
	Retiring bool
	// Reason names why a refused decision was refused; empty on accept.
	Reason string
}

// cutoff is an optional point in time: never, always (from the beginning of
// time), or at a time.
type cutoff struct {
	set    bool
	always bool
	at     time.Time
}

func never() cutoff            { return cutoff{} }
func always() cutoff           { return cutoff{set: true, always: true} }
func at(t time.Time) cutoff    { return cutoff{set: true, at: t} }
func (c cutoff) isNever() bool { return !c.set }

// before reports t strictly before the cutoff.
func (c cutoff) before(t time.Time) bool {
	switch {
	case !c.set:
		return true
	case c.always:
		return false
	default:
		return t.Before(c.at)
	}
}

func cmin(a, b cutoff) cutoff {
	switch {
	case a.isNever():
		return b
	case b.isNever():
		return a
	case a.always || b.always:
		return always()
	case a.at.Before(b.at):
		return a
	default:
		return b
	}
}

func cmax(a, b cutoff) cutoff {
	switch {
	case a.isNever() || b.isNever():
		return never()
	case a.always:
		return b
	case b.always:
		return a
	case a.at.After(b.at):
		return a
	default:
		return b
	}
}

func (p Policy) allows(id string) bool {
	return p.Allowed == nil || slices.Contains(p.Allowed, id)
}

func (p Policy) retireAfter(id string) cutoff {
	if t, ok := p.RetireAfter[id]; ok {
		return at(t)
	}
	return never()
}

// cutoffOf is the layer's own cutoff for id: an id it does not allow is
// retired from the beginning of time.
func (p Policy) cutoffOf(id string) cutoff {
	if !p.allows(id) {
		return always()
	}
	return p.retireAfter(id)
}

// cutoffEff is when id stops verifying on its own. A composite retires at its
// own date, or once both components have; one live component keeps it live.
// An unregistered id is never live.
func (p Policy) cutoffEff(reg Registry, id string) cutoff {
	e, ok := reg.Lookup(id)
	if !ok {
		return always()
	}
	if len(e.Components) != 2 {
		return p.cutoffOf(id)
	}
	return cmin(p.cutoffOf(id), cmax(p.cutoffOf(e.Components[0]), p.cutoffOf(e.Components[1])))
}

// Live reports whether id is not retired at now.
func (p Policy) Live(reg Registry, id string, now time.Time) bool {
	return p.cutoffEff(reg, id).before(now)
}

func isRSA(reg Registry, id string) bool {
	e, ok := reg.Lookup(id)
	return ok && e.Family == cryptoutil.FamilyRSA
}

// floorOK applies the RSA floor to an RSA key or a composite with an RSA
// component; every other registered key passes.
func (p Policy) floorOK(reg Registry, k Key) bool {
	e, ok := reg.Lookup(k.Algorithm)
	if !ok {
		return false
	}
	rsa := e.Family == cryptoutil.FamilyRSA
	if len(e.Components) == 2 {
		rsa = isRSA(reg, e.Components[0]) || isRSA(reg, e.Components[1])
	}
	return !rsa || p.MinRSABits <= k.RSABits
}

// wellFormed reports whether a signature under id can verify at all: the id
// is registered and, for a composite, both components are registered
// primitives.
func wellFormed(reg Registry, id string) bool {
	e, ok := reg.Lookup(id)
	if !ok {
		return false
	}
	if len(e.Components) == 0 {
		return true
	}
	if len(e.Components) != 2 {
		return false
	}
	for _, c := range e.Components {
		ce, ok := reg.Lookup(c)
		if !ok || len(ce.Components) != 0 {
			return false
		}
	}
	return true
}

// Decide returns the verdict on a signature that verified under k, at now,
// with the countersignatures that cover its envelope.
func (p Policy) Decide(reg Registry, k Key, now time.Time, countersigs []Countersig) Decision {
	d := Decision{Live: p.Live(reg, k.Algorithm, now)}
	if since, ok := p.RetiringSince[k.Algorithm]; ok {
		d.Retiring = !now.Before(since)
	}
	_, registered := reg.Lookup(k.Algorithm)
	switch {
	case !registered:
		d.Reason = ReasonUnregistered
	case !p.allows(k.Algorithm):
		d.Reason = ReasonNotAllowed
	case !p.floorOK(reg, k):
		d.Reason = ReasonBelowRSAFloor
	case !wellFormed(reg, k.Algorithm):
		d.Reason = ReasonBadComposite
	case d.Live:
		d.Accept = true
	case slices.ContainsFunc(countersigs, func(cs Countersig) bool { return p.carries(reg, k, now, cs) }):
		d.Accept = true
	case len(countersigs) == 0:
		d.Reason = ReasonRetiredNoCover
	default:
		d.Reason = ReasonRetired
	}
	return d
}

// carries reports whether one countersignature carries a signature under k
// past its cutoff: it was made before k's cutoff, and its key's algorithm is
// live now, meets the floor and can verify.
func (p Policy) carries(reg Registry, k Key, now time.Time, cs Countersig) bool {
	// An unset CreatedAt is an absent record, not the beginning of time.
	return !cs.CreatedAt.IsZero() &&
		p.cutoffEff(reg, k.Algorithm).before(cs.CreatedAt) &&
		p.Live(reg, cs.Key.Algorithm, now) &&
		p.floorOK(reg, cs.Key) &&
		wellFormed(reg, cs.Key.Algorithm)
}

// Effective narrows layers in order: platform, then tenant, then witness.
// Allowed is the intersection, the RSA floor the highest, each retirement
// the earliest. RetiringSince is the union, earliest date first.
func Effective(layers ...Policy) Policy {
	var out Policy
	for _, l := range layers {
		switch {
		case l.Allowed == nil:
		case out.Allowed == nil:
			out.Allowed = slices.Clone(l.Allowed)
			if out.Allowed == nil {
				out.Allowed = []string{}
			}
		default:
			out.Allowed = slices.DeleteFunc(out.Allowed, func(id string) bool { return !slices.Contains(l.Allowed, id) })
		}
		out.MinRSABits = max(out.MinRSABits, l.MinRSABits)
		out.RetireAfter = mergeEarliest(out.RetireAfter, l.RetireAfter)
		out.RetiringSince = mergeEarliest(out.RetiringSince, l.RetiringSince)
	}
	return out
}

func mergeEarliest(into, from map[string]time.Time) map[string]time.Time {
	for id, t := range from {
		if into == nil {
			into = map[string]time.Time{}
		}
		if cur, ok := into[id]; !ok || t.Before(cur) {
			into[id] = t
		}
	}
	return into
}

// RetiringFrom is the date the platform default marks P-256 and Ed25519
// retiring: the NSA advisory of 2026-12-02 (pqc-advisory-2026-12).
var RetiringFrom = time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)

// PlatformDefault is the platform layer #24617 names: every registered id,
// an RSA floor of 2048 bits, and P-256 and Ed25519 marked retiring. It sets
// no cutoff: when they stop verifying is a decision for Cole, and until then
// the default refuses nothing the registry and the floor admit.
func PlatformDefault() Policy {
	return Policy{
		MinRSABits: 2048,
		RetiringSince: map[string]time.Time{
			"ecdsa-p256-sha256": RetiringFrom,
			"ed25519":           RetiringFrom,
		},
	}
}
