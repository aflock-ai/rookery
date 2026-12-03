// jade:ring local

package algpolicy

// formal:differential crypto-agility TestFormalCryptoAgilityPolicy
//
// Binds Policy.Decide and Effective to the REQUIRED model of crypto agility
// (formal/crypto-agility/CryptoAgility/PolicyVectors.lean, #24617). Each
// vector is the model's `accept` under the effective policy of a platform,
// tenant and witness layer, with every signature checking and every
// countersignature covering the envelope: what is left is the algorithm
// decision this package owns.
//
// The vectors live in the Judge monorepo, so the test skips when they are
// not on disk and FAILS instead when JADE_FORMAL_DIFFERENTIAL=1. Any other
// read error fails it.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"testing"
	"time"
)

const policyVectors = "../../../../formal/crypto-agility/vectors/policy.json"

type vectorEntry struct {
	ID          string   `json:"id"`
	Family      string   `json:"family"`
	QuantumSafe bool     `json:"quantum_safe"`
	Components  []string `json:"components"`
}

type vectorLayer struct {
	Name        string           `json:"name"`
	Allowed     *[]string        `json:"allowed"`
	MinRSABits  int              `json:"min_rsa_bits"`
	RetireAfter map[string]int64 `json:"retire_after"`
}

type vectorCountersig struct {
	CreatedAt int64  `json:"created_at"`
	Key       string `json:"key"`
	RSABits   int    `json:"rsa_bits"`
}

type vectorCase struct {
	Platform   string            `json:"platform"`
	Tenant     string            `json:"tenant"`
	Witness    string            `json:"witness"`
	Key        string            `json:"key"`
	RSABits    int               `json:"rsa_bits"`
	Now        int64             `json:"now"`
	Countersig *vectorCountersig `json:"countersig"`
	Live       bool              `json:"live"`
	Accept     bool              `json:"accept"`
}

type vectorFile struct {
	Registry []vectorEntry `json:"registry"`
	Layers   []vectorLayer `json:"layers"`
	Cases    []vectorCase  `json:"cases"`
}

type tableRegistry []Entry

func (r tableRegistry) Lookup(id string) (Entry, bool) {
	for _, e := range r {
		if e.ID == id {
			return e, true
		}
	}
	return Entry{}, false
}

func (l vectorLayer) policy() Policy {
	p := Policy{MinRSABits: l.MinRSABits}
	if l.Allowed != nil {
		p.Allowed = append([]string{}, (*l.Allowed)...)
	}
	if len(l.RetireAfter) > 0 {
		p.RetireAfter = map[string]time.Time{}
		for id, t := range l.RetireAfter {
			p.RetireAfter[id] = time.Unix(t, 0)
		}
	}
	return p
}

func TestFormalCryptoAgilityPolicy(t *testing.T) {
	raw, err := os.ReadFile(policyVectors)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) || os.Getenv("JADE_FORMAL_DIFFERENTIAL") != "" {
			t.Fatalf("formal:differential: the model's vectors are unreadable: %v", err)
		}
		t.Skipf("formal:differential: vectors not on disk (%v); set JADE_FORMAL_DIFFERENTIAL=1 to make this fatal", err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("decode %s: %v", policyVectors, err)
	}
	reg := make(tableRegistry, 0, len(vf.Registry))
	for _, e := range vf.Registry {
		reg = append(reg, Entry(e))
	}
	layers := map[string]Policy{}
	for _, l := range vf.Layers {
		layers[l.Name] = l.policy()
	}
	layer := func(name string) Policy {
		p, ok := layers[name]
		if !ok {
			t.Fatalf("vector names unknown layer %q", name)
		}
		return p
	}

	// Guard against a vector file that stopped exercising a branch.
	var accepts, refusals, carried int
	for i, c := range vf.Cases {
		pol := Effective(layer(c.Platform), layer(c.Tenant), layer(c.Witness))
		var css []Countersig
		if c.Countersig != nil {
			css = []Countersig{{
				CreatedAt: time.Unix(c.Countersig.CreatedAt, 0),
				Key:       Key{Algorithm: c.Countersig.Key, RSABits: c.Countersig.RSABits},
			}}
		}
		now := time.Unix(c.Now, 0)
		k := Key{Algorithm: c.Key, RSABits: c.RSABits}
		name := fmt.Sprintf("%d/%s+%s+%s/%s-%d/now=%d/cs=%v", i, c.Platform, c.Tenant, c.Witness, c.Key, c.RSABits, c.Now, c.Countersig)

		if got := pol.Live(reg, c.Key, now); got != c.Live {
			t.Errorf("%s: Live = %v, model says %v", name, got, c.Live)
		}
		d := pol.Decide(reg, k, now, css)
		if d.Accept != c.Accept {
			t.Errorf("%s: Accept = %v (%s), model says %v", name, d.Accept, d.Reason, c.Accept)
		}
		if d.Accept == (d.Reason != "") {
			t.Errorf("%s: Accept = %v with reason %q: a refusal names its reason and an acceptance none", name, d.Accept, d.Reason)
		}
		switch {
		case !c.Accept:
			refusals++
		case !c.Live:
			carried++
		default:
			accepts++
		}
	}
	if accepts == 0 || refusals == 0 || carried == 0 {
		t.Fatalf("vectors no longer cover every verdict: %d live accepts, %d refusals, %d countersigned accepts", accepts, refusals, carried)
	}
	t.Logf("%d cases agree with the model (%d live accepts, %d refusals, %d countersigned accepts)", len(vf.Cases), accepts, refusals, carried)
}
