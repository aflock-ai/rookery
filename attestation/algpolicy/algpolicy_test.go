// jade:ring local

package algpolicy

import (
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// The platform default refuses nothing the registry and the RSA floor admit,
// at any time: no cutoff is set until Cole picks one.
func TestPlatformDefaultRetiresNothing(t *testing.T) {
	p := PlatformDefault()
	for _, a := range cryptoutil.Algorithms() {
		for _, now := range []time.Time{RetiringFrom.Add(-time.Hour), RetiringFrom, RetiringFrom.AddDate(30, 0, 0)} {
			d := p.Decide(Algorithms, Key{Algorithm: a.ID, RSABits: 3072}, now, nil)
			if !d.Accept || !d.Live {
				t.Errorf("%s at %s: %+v, want accepted and live", a.ID, now, d)
			}
			wantRetiring := (a.ID == "ecdsa-p256-sha256" || a.ID == "ed25519") && !now.Before(RetiringFrom)
			if d.Retiring != wantRetiring {
				t.Errorf("%s: Retiring = %v, want %v", a.ID, d.Retiring, wantRetiring)
			}
		}
	}
}

func TestPlatformDefaultRefusals(t *testing.T) {
	p := PlatformDefault()
	now := RetiringFrom
	for _, tc := range []struct {
		key    Key
		reason string
	}{
		{Key{Algorithm: "rsa-pss-sha256", RSABits: 2047}, ReasonBelowRSAFloor},
		{Key{Algorithm: "rsa-pkcs1-sha256", RSABits: 1024}, ReasonBelowRSAFloor},
		{Key{Algorithm: "rsa-pss-sha256"}, ReasonBelowRSAFloor},
		{Key{Algorithm: cryptoutil.AlgorithmUnregistered}, ReasonUnregistered},
		{Key{Algorithm: cryptoutil.InferredAlgorithmPrefix + "ecdsa-p256-sha256"}, ReasonUnregistered},
		{Key{Algorithm: ""}, ReasonUnregistered},
		{Key{Algorithm: "ECDSA-P256-SHA256"}, ReasonUnregistered},
	} {
		d := p.Decide(Algorithms, tc.key, now, nil)
		if d.Accept || d.Reason != tc.reason {
			t.Errorf("%+v: %+v, want refused with %s", tc.key, d, tc.reason)
		}
	}
	if d := p.Decide(Algorithms, Key{Algorithm: "rsa-pss-sha256", RSABits: 2048}, now, nil); !d.Accept {
		t.Errorf("RSA-2048 refused: %+v", d)
	}
}

// The adapter reports every rookery registry entry, family included.
func TestAlgorithmsAdapter(t *testing.T) {
	for _, a := range cryptoutil.Algorithms() {
		e, ok := Algorithms.Lookup(a.ID)
		if !ok || e.ID != a.ID || e.Family != a.Family || e.QuantumSafe != a.QuantumSafe || len(e.Components) != 0 {
			t.Errorf("Lookup(%q) = %+v, %v", a.ID, e, ok)
		}
	}
}

// A layer can only remove: a tenant cannot re-allow, lower the floor, or
// postpone a retirement, and Effective does not alias its inputs.
func TestEffectiveOnlyNarrows(t *testing.T) {
	cut := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	platform := Policy{Allowed: []string{"ecdsa-p384-sha384", "ed25519"}, MinRSABits: 2048,
		RetireAfter: map[string]time.Time{"ed25519": cut}}
	tenant := Policy{Allowed: []string{"ed25519", "rsa-pss-sha256"}, MinRSABits: 1024,
		RetireAfter: map[string]time.Time{"ed25519": cut.AddDate(1, 0, 0)}}
	got := Effective(platform, tenant, Policy{})
	if len(got.Allowed) != 1 || got.Allowed[0] != "ed25519" {
		t.Errorf("Allowed = %v, want [ed25519]", got.Allowed)
	}
	if got.MinRSABits != 2048 {
		t.Errorf("MinRSABits = %d, want 2048", got.MinRSABits)
	}
	if !got.RetireAfter["ed25519"].Equal(cut) {
		t.Errorf("RetireAfter = %v, want %v", got.RetireAfter, cut)
	}
	got.Allowed[0] = "x"
	got.RetireAfter["ed25519"] = time.Time{}
	if platform.Allowed[0] != "ecdsa-p384-sha384" || tenant.Allowed[0] != "ed25519" || !platform.RetireAfter["ed25519"].Equal(cut) {
		t.Error("Effective aliased an input layer")
	}
	if e := Effective(Policy{}, Policy{Allowed: []string{}}); e.Allowed == nil || len(e.Allowed) != 0 {
		t.Errorf("an empty allow list must admit nothing, got %#v", e.Allowed)
	}
}

type testRegistry []Entry

func (r testRegistry) Lookup(id string) (Entry, bool) {
	for _, e := range r {
		if e.ID == id {
			return e, true
		}
	}
	return Entry{}, false
}

// The countersign rule (Lean `countersign_rule`, `retired_needs_live_countersig`)
// and composite liveness (`composite_live_iff`, `retire_component_keeps_live`).
// formal/crypto-agility vectors replay the full model in a follow-up.
func TestCountersignAndComposite(t *testing.T) {
	reg := testRegistry{
		{ID: "ecdsa-p256-sha256", Family: "ecdsa"}, {ID: "ecdsa-p384-sha384", Family: "ecdsa"},
		{ID: "ml-dsa-65", Family: "ml-dsa", QuantumSafe: true},
		{ID: "mldsa65-ecdsa-p256", Family: "composite", QuantumSafe: true, Components: []string{"ml-dsa-65", "ecdsa-p256-sha256"}},
		{ID: "bad-composite", Family: "composite", Components: []string{"ml-dsa-65", "nope"}},
	}
	cut := time.Unix(1000, 0)
	p := Policy{RetireAfter: map[string]time.Time{"ecdsa-p256-sha256": cut}}
	p256 := Key{Algorithm: "ecdsa-p256-sha256"}
	p384 := Key{Algorithm: "ecdsa-p384-sha384"}
	before, after := cut.Add(-time.Second), cut.Add(time.Hour)
	for _, tc := range []struct {
		name   string
		k      Key
		now    time.Time
		cs     []Countersig
		accept bool
		reason string
	}{
		{"live before cutoff", p256, before, nil, true, ""},
		{"retired at cutoff", p256, cut, nil, false, ReasonRetiredNoCover},
		{"carried by p384 countersig made before cutoff", p256, after, []Countersig{{CreatedAt: before, Key: p384}}, true, ""},
		{"countersig made at cutoff", p256, after, []Countersig{{CreatedAt: cut, Key: p384}}, false, ReasonRetired},
		{"countersig with no created_at", p256, after, []Countersig{{Key: p384}}, false, ReasonRetired},
		{"countersig by a retired key", p256, after, []Countersig{{CreatedAt: before, Key: p256}}, false, ReasonRetired},
		{"countersig by an unregistered key", p256, after, []Countersig{{CreatedAt: before, Key: Key{Algorithm: "x"}}}, false, ReasonRetired},
		{"composite live while ml-dsa is", Key{Algorithm: "mldsa65-ecdsa-p256"}, after, nil, true, ""},
		{"composite with unregistered component", Key{Algorithm: "bad-composite"}, before, nil, false, ReasonBadComposite},
	} {
		d := p.Decide(reg, tc.k, tc.now, tc.cs)
		if d.Accept != tc.accept || d.Reason != tc.reason {
			t.Errorf("%s: %+v, want accept=%v reason=%q", tc.name, d, tc.accept, tc.reason)
		}
	}
	both := Policy{RetireAfter: map[string]time.Time{"ecdsa-p256-sha256": cut, "ml-dsa-65": cut}}
	if both.Live(reg, "mldsa65-ecdsa-p256", after) {
		t.Error("composite live after both components retired")
	}
}
