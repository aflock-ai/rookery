// jade:ring local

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

package standards

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/testkit/leanbuild"
)

// formal:differential ci-provenance TestCeilingMatchesLeanModel

// TestCeilingMatchesLeanModel runs generated observation sets through the Go
// ceiling (Observations -> evidence -> DeriveSLSA / DeriveALPS) and through
// `deriveSlsa` / `deriveAlps` in the Lean model (formal/ci-provenance,
// `ciprov-eval` fns "slsa" and "alps"), and requires the levels to agree.
//
// What this binds and what it does not:
//   - The DECISION (evidence Booleans -> level) is compared exhaustively: every
//     one of the 2^5 SLSA and 2^6 ALPS evidence vectors, not only the ones the
//     observation mapping can produce.
//   - The OBSERVATION MAPPING (Observations -> evidence) has no counterpart in
//     the model: the model's `emit` maps a Deployment and an adversary, which
//     cilock cannot observe. Generated observations are pushed through the Go
//     mapping and the resulting evidence is evaluated by BOTH sides, so the
//     mapping is exercised, but its correctness is argued in guidance.go, not
//     proved.
//
// Set CIPROV_EVAL to a built `ciprov-eval`; otherwise it is built from
// ../../formal/ci-provenance with lake, and the test skips when neither
// exists (the model lives on feat/formal-ci-provenance until it merges).
func TestCeilingMatchesLeanModel(t *testing.T) {
	eval := leanEvaluator(t)

	var slsaCases []SLSAEvidence
	for m := 0; m < 1<<5; m++ {
		slsaCases = append(slsaCases, SLSAEvidence{
			Present: m&1 != 0, HostedWorkflowSigner: m&2 != 0, TrustedBuilderSigner: m&4 != 0,
			Timestamped: m&8 != 0, EphemeralRunner: m&16 != 0,
		})
	}
	var alpsCases []ALPSEvidence
	for m := 0; m < 1<<6; m++ {
		alpsCases = append(alpsCases, ALPSEvidence{
			Signed: m&1 != 0, Issued: m&2 != 0, Timestamped: m&4 != 0,
			BoundaryClaimed: m&8 != 0, BoundaryByObserver: m&16 != 0, Isolated: m&32 != 0,
		})
	}
	principals := []string{PrincipalUnknown, PrincipalKey, PrincipalHuman, PrincipalAgent, PrincipalWorkflow}
	rng := rand.New(rand.NewSource(20260924)) //nolint:gosec // deterministic test cases, not crypto
	for i := 0; i < 2000; i++ {
		o := Observations{
			Signed: rng.Intn(4) != 0, Provenance: rng.Intn(3) != 0, Timestamped: rng.Intn(3) != 0,
			HostedRunner: rng.Intn(2) == 0, TrustedBuilder: rng.Intn(3) == 0,
			BoundaryByObserver: rng.Intn(4) == 0, Isolated: rng.Intn(4) == 0,
			Principal: principals[rng.Intn(len(principals))],
		}
		if o.BoundaryByObserver {
			o.Boundary = &BoundaryReport{Credited: rng.Intn(2) == 0}
		}
		slsaCases = append(slsaCases, o.SLSAEvidence())
		alpsCases = append(alpsCases, o.ALPSEvidence())
	}

	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	for _, c := range slsaCases {
		if err := enc.Encode(struct {
			Fn string `json:"fn"`
			SLSAEvidence
		}{"slsa", c}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range alpsCases {
		if err := enc.Encode(struct {
			Fn string `json:"fn"`
			ALPSEvidence
		}{"alps", c}); err != nil {
			t.Fatal(err)
		}
	}
	out := runLeanEvaluator(t, eval, in.Bytes())
	if want := len(slsaCases) + len(alpsCases); len(out) != want {
		t.Fatalf("lean evaluator returned %d results for %d cases", len(out), want)
	}
	seenSLSA, seenALPS := map[SLSALevel]int{}, map[ALPSLevel]int{}
	for i, c := range slsaCases {
		lean := leanLevel(t, i, out[i])
		got := DeriveSLSA(c)
		seenSLSA[got]++
		if got.String() != lean {
			t.Fatalf("slsa case %d %+v: Go %s, Lean %s", i, c, got, lean)
		}
	}
	for j, c := range alpsCases {
		i := len(slsaCases) + j
		lean := leanLevel(t, i, out[i])
		got := DeriveALPS(c)
		seenALPS[got]++
		if got.String() != lean {
			t.Fatalf("alps case %d %+v: Go %s, Lean %s", j, c, got, lean)
		}
	}
	// Guard against a vacuous pass: every level must have occurred.
	for _, l := range []SLSALevel{SLSANone, SLSAL1, SLSAL2, SLSAL3} {
		if seenSLSA[l] == 0 {
			t.Fatalf("no case produced SLSA %s", l)
		}
	}
	for _, l := range []ALPSLevel{ALPSUnknown, ALPS0, ALPS1, ALPS2, ALPS3} {
		if seenALPS[l] == 0 {
			t.Fatalf("no case produced %s", l)
		}
	}
	t.Logf("%d SLSA and %d ALPS cases agree: %v %v", len(slsaCases), len(alpsCases), seenSLSA, seenALPS)
}

func leanLevel(t *testing.T, i int, raw []byte) string {
	t.Helper()
	var r struct {
		Level string `json:"level"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(raw, &r); err != nil || r.Error != "" {
		t.Fatalf("case %d: lean result %q: %v %s", i, raw, err, r.Error)
	}
	return r.Level
}

func leanEvaluator(t *testing.T) string {
	t.Helper()
	if bin := os.Getenv("CIPROV_EVAL"); bin != "" {
		if _, err := os.Stat(bin); err != nil {
			t.Fatalf("CIPROV_EVAL=%s: %v", bin, err)
		}
		return bin
	}
	dir, err := filepath.Abs(filepath.Join("..", "..", "formal", "ci-provenance"))
	if err != nil {
		t.Fatal(err)
	}
	// Always run the incremental build: reusing an existing binary would
	// compare the code against whatever model was built last.
	if _, err := os.Stat(dir); err != nil {
		t.Skip("Lean model formal/ci-provenance not in this tree; set CIPROV_EVAL to run the differential test")
	}
	// A private copy, built under a lock: policy and slsa/l3 build the same
	// target in the same .lake (#12822).
	return leanbuild.Build(t, dir, "ciprov-eval", "Lean evaluator not built and `lake` not on PATH; install elan to run the differential test")
}

func runLeanEvaluator(t *testing.T, bin string, input []byte) [][]byte {
	t.Helper()
	cmd := exec.Command(bin)
	cmd.Stdin = bytes.NewReader(input)
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("ciprov-eval: %v", err)
	}
	var lines [][]byte
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		lines = append(lines, append([]byte(nil), sc.Bytes()...))
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return lines
}

// boundaryVectors replays nodeevidence's golden vectors (lane A1) through
// nodeevidence.Verify (lane F1) and returns each boundaryByObserver bit by name.
// A vector in pendingB4m keeps the contract's bit: F1 must refuse it for the
// unread mount table alone, and once Verify credits it the name must go.
func boundaryVectors(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("nodeevidence", "testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Base  map[string]any `json:"base"`
		Cases []struct {
			Name            string         `json:"name"`
			Set             map[string]any `json:"set"`
			Credited        bool           `json:"credited"`
			ReceiptSigner   string         `json:"receipt_signer"`
			TamperSignature bool           `json:"tamper_signature"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, c := range f.Cases {
		var doc map[string]any
		b, _ := json.Marshal(f.Base)
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		for ptr, v := range c.Set {
			setJSONPointer(t, doc, ptr, v)
		}
		var in nodeevidence.Inputs
		var p nodeevidence.Policy
		ins := doc["inputs"].(map[string]any)
		decodeStrict(t, ins["collection"], &in.Collection)
		decodeStrict(t, ins["registration"], &in.Registration)
		decodeStrict(t, doc["policy"], &p)
		rc := ins["receipt"].(map[string]any)
		decodeStrict(t, rc["timestamped_at"], &in.Receipt.TimestampedAt)
		label := "nodeevidence-test-node"
		if c.ReceiptSigner == "other" {
			label = "nodeevidence-test-other"
		}
		in.Receipt.Envelope = signVectorReceipt(t, label, rc["statement"], c.TamperSignature)
		r := nodeevidence.Verify(in, p)
		out[c.Name] = r.Credited
		if slices.Contains(pendingB4m, c.Name) {
			pendingOnly := c.Credited && !r.Credited && !slices.ContainsFunc(r.Failed, func(x nodeevidence.Failure) bool {
				return x.Check != nodeevidence.CheckMounts
			})
			if !pendingOnly {
				t.Fatalf("vector %s is pending B4m: want a credited vector refused only by B4m, got %+v", c.Name, r)
			}
			out[c.Name] = c.Credited
			continue
		}
		if r.Credited != c.Credited {
			t.Fatalf("vector %s: credited %v, the vector says %v (%+v)", c.Name, r.Credited, c.Credited, r.Failed)
		}
	}
	return out
}

// pendingB4m is nodeevidence's one list of credited vectors F1 cannot credit
// before B4m reads the agent's mount table back.
var pendingB4m = nodeevidence.PendingB4m()

// signVectorReceipt signs a vector's receipt statement as the vectors' "about"
// says: the P-256 key whose scalar is sha256(label) mod (n-1) + 1.
func signVectorReceipt(t *testing.T, label string, statement any, tamper bool) dsse.Envelope {
	t.Helper()
	sum := sha256.Sum256([]byte(label))
	n := new(big.Int).Sub(elliptic.P256().Params().N, big.NewInt(1))
	d := new(big.Int).Add(new(big.Int).Mod(new(big.Int).SetBytes(sum[:]), n), big.NewInt(1))
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d.FillBytes(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(statement)
	env, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader(b),
		dsse.SignWithSigners(cryptoutil.NewECDSASigner(key, crypto.SHA256)))
	if err != nil {
		t.Fatal(err)
	}
	if tamper {
		env.Signatures[0].Signature[len(env.Signatures[0].Signature)/2] ^= 0xff
	}
	return env
}

func decodeStrict(t *testing.T, v, into any) {
	t.Helper()
	b, _ := json.Marshal(v)
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		t.Fatalf("decode %T: %v", into, err)
	}
}

func setJSONPointer(t *testing.T, doc any, ptr string, v any) {
	t.Helper()
	toks := strings.Split(strings.TrimPrefix(ptr, "/"), "/")
	for i, tok := range toks {
		last := i == len(toks)-1
		switch n := doc.(type) {
		case map[string]any:
			if _, ok := n[tok]; !ok {
				t.Fatalf("pointer %s: no member %q", ptr, tok)
			}
			if last {
				n[tok] = v
				return
			}
			doc = n[tok]
		case []any:
			idx, err := strconv.Atoi(tok)
			if err != nil || idx < 0 || idx >= len(n) {
				t.Fatalf("pointer %s: bad index %q", ptr, tok)
			}
			if last {
				n[idx] = v
				return
			}
			doc = n[idx]
		default:
			t.Fatalf("pointer %s: %q is not a container", ptr, tok)
		}
	}
}

// TestBoundaryVerdictMatchesLeanModel is lane F3: the boundaryByObserver bit
// the Go verifier derives from each golden vector, combined with every
// signed/issued/timestamped/isolated vector, gives the same level in Go's
// DeriveALPS and in the reference verifier `deriveAlps`
// (formal/ci-provenance/CiProvenance/Alps.lean:155-160).
//
// What it does not bind (gap G-1 in the plan): the Lean Evidence has no field
// for the session-key binding (B7) or any other B check. The model decides on
// the bit; the Go decides the bit. The Go verifier is ahead of the proof, and
// these vectors are the specification of that part until a model states it.
func TestBoundaryVerdictMatchesLeanModel(t *testing.T) {
	verdicts := boundaryVectors(t)
	eval := leanEvaluator(t)

	type row struct {
		vector string
		ev     ALPSEvidence
	}
	var rows []row
	credited := 0
	for name, bit := range verdicts {
		if bit {
			credited++
		}
		for m := 0; m < 1<<4; m++ {
			rows = append(rows, row{name, ALPSEvidence{
				Signed: m&1 != 0, Issued: m&2 != 0, Timestamped: m&4 != 0, Isolated: m&8 != 0,
				// The strict bit is the verifier's; a boundary nobody credited
				// is not even claimed (alps2_lax_boundary).
				BoundaryClaimed: bit, BoundaryByObserver: bit,
			}})
		}
	}
	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	for _, r := range rows {
		if err := enc.Encode(struct {
			Fn string `json:"fn"`
			ALPSEvidence
		}{"alps", r.ev}); err != nil {
			t.Fatal(err)
		}
	}
	out := runLeanEvaluator(t, eval, in.Bytes())
	if len(out) != len(rows) {
		t.Fatalf("lean evaluator returned %d results for %d rows", len(out), len(rows))
	}
	alps2 := 0
	for i, r := range rows {
		got, lean := DeriveALPS(r.ev), leanLevel(t, i, out[i])
		if got.String() != lean {
			t.Fatalf("vector %s, evidence %+v: Go %s, Lean %s", r.vector, r.ev, got, lean)
		}
		if got == ALPS2 {
			alps2++
			if !verdicts[r.vector] {
				t.Fatalf("vector %s reached ALPS-2 without a credited boundary", r.vector)
			}
		}
	}
	// Guard against a vacuous pass: each credited vector reaches ALPS-2 exactly
	// once, when signed, issued, timestamped and not isolated.
	if credited == 0 || alps2 != credited {
		t.Fatalf("%d rows reached ALPS-2, want exactly one for each of %d credited vectors", alps2, credited)
	}
}
