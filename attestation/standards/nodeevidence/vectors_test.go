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

package nodeevidence

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
)

// Vector is one golden case: apply Set (RFC 6901 pointer -> value) to the
// base, sign the receipt statement (see vectorFile.About), then
// Verify(Inputs, Policy). F1 replays these; A1 proves each is well formed.
type Vector struct {
	Name            string         `json:"name"`
	Set             map[string]any `json:"set"`
	Credited        bool           `json:"credited"`
	MustFail        []Check        `json:"must_fail"`
	SchemaValid     bool           `json:"schema_valid"`
	ReceiptSigner   string         `json:"receipt_signer,omitempty"`
	TamperSignature bool           `json:"tamper_signature,omitempty"`
}

type vectorFile struct {
	Schema string         `json:"schema"`
	About  string         `json:"about"`
	Base   map[string]any `json:"base"`
	Cases  []Vector       `json:"cases"`
}

// testKey is the deterministic test-only P-256 key the vectors are signed
// with: scalar sha256(label) mod (n-1) + 1, so no private key is committed.
func testKey(t *testing.T, label string) *ecdsa.PrivateKey {
	t.Helper()
	sum := sha256.Sum256([]byte(label))
	n := new(big.Int).Sub(elliptic.P256().Params().N, big.NewInt(1))
	d := new(big.Int).Add(new(big.Int).Mod(new(big.Int).SetBytes(sum[:]), n), big.NewInt(1))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d.FillBytes(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// loadVectors returns each case applied to the base and turned into Inputs.
func loadVectors(t *testing.T) ([]Vector, []Inputs, []Policy, []map[string]any) {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	ins := make([]Inputs, 0, len(f.Cases))
	pols := make([]Policy, 0, len(f.Cases))
	docs := make([]map[string]any, 0, len(f.Cases))
	for _, c := range f.Cases {
		var doc map[string]any
		if err := json.Unmarshal(mustJSON(t, f.Base), &doc); err != nil {
			t.Fatal(err)
		}
		for ptr, v := range c.Set {
			setPointer(t, doc, ptr, v)
		}
		in := doc["inputs"].(map[string]any)
		var out Inputs
		var p Policy
		strict(t, in["collection"], &out.Collection)
		strict(t, in["registration"], &out.Registration)
		strict(t, doc["policy"], &p)
		rc := in["receipt"].(map[string]any)
		out.Receipt.Envelope = signReceipt(t, rc["statement"], c)
		if out.Receipt.TimestampedAt, err = time.Parse(time.RFC3339, rc["timestamped_at"].(string)); err != nil {
			t.Fatal(err)
		}
		ins, pols, docs = append(ins, out), append(pols, p), append(docs, doc)
	}
	return f.Cases, ins, pols, docs
}

func signReceipt(t *testing.T, statement any, c Vector) dsse.Envelope {
	t.Helper()
	label := "nodeevidence-test-node"
	if c.ReceiptSigner == "other" {
		label = "nodeevidence-test-other"
	}
	signer := cryptoutil.NewECDSASigner(testKey(t, label), crypto.SHA256)
	env, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader(mustJSON(t, statement)), dsse.SignWithSigners(signer))
	if err != nil {
		t.Fatal(err)
	}
	if c.TamperSignature {
		env.Signatures[0].Signature[len(env.Signatures[0].Signature)/2] ^= 0xff
	}
	return env
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// strict refuses a member the Go types do not have, so a pointer typo cannot
// leave the base silently unchanged.
func strict(t *testing.T, v any, into any) {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(mustJSON(t, v)))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		t.Fatalf("decode %T: %v", into, err)
	}
}

// setPointer replaces the member a pointer names; the member must exist.
func setPointer(t *testing.T, doc any, ptr string, v any) {
	t.Helper()
	toks := strings.Split(strings.TrimPrefix(ptr, "/"), "/")
	for i, tok := range toks {
		tok = strings.NewReplacer("~1", "/", "~0", "~").Replace(tok)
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

// receiptVerifies reports whether env verifies under the base node key.
func receiptVerifies(t *testing.T, env dsse.Envelope) bool {
	t.Helper()
	v := cryptoutil.NewECDSAVerifier(&testKey(t, "nodeevidence-test-node").PublicKey, crypto.SHA256)
	_, err := env.Verify(dsse.VerifyWithVerifiers(v))
	return err == nil
}

// TestVectorsAreWellFormed: one credited case and at least one failure per
// check; each predicate's schema validity as declared; boundary_sha256
// recomputing except where built to break it; the signature cases breaking
// the signature and only they; the collection time inside the session leaf's
// validity except in the leaf cases, where a null bound decodes to zero; the
// base's keys, subjects and tenant agreeing, and its node key being the
// deterministic test key.
func TestVectorsAreWellFormed(t *testing.T) {
	cases, ins, _, docs := loadVectors(t)
	reg, bnd := compile(t, RegistrationSchema()), compile(t, BoundarySchema())
	named, credited := map[Check]bool{}, 0
	for i, c := range cases {
		for _, k := range c.MustFail {
			named[k] = true
		}
		if c.Credited {
			credited++
			if len(c.MustFail) != 0 {
				t.Errorf("%s: credited but must fail %v", c.Name, c.MustFail)
			}
		}
		in := docs[i]["inputs"].(map[string]any)
		st := in["receipt"].(map[string]any)["statement"].(map[string]any)
		if valid := bnd.Validate(st["predicate"]) == nil && reg.Validate(in["registration"].(map[string]any)["predicate"]) == nil; valid != c.SchemaValid {
			t.Errorf("%s: schema valid %v, declared %v", c.Name, valid, c.SchemaValid)
		}
		var lb LaunchBoundary
		strict(t, st["predicate"], &lb)
		d, err := BoundaryDigest(lb.Profile)
		if err != nil {
			t.Fatal(err)
		}
		if recomputes := d == lb.Profile.BoundarySHA256; recomputes == (c.Name == "b4-boundary-digest-does-not-recompute") {
			t.Errorf("%s: boundary digest recomputes=%v", c.Name, recomputes)
		}
		if verifies := receiptVerifies(t, ins[i].Receipt.Envelope); verifies == (c.TamperSignature || c.ReceiptSigner != "") {
			t.Errorf("%s: receipt verifies under the node key = %v", c.Name, verifies)
		}
		col := ins[i].Collection
		inLeaf := !col.LeafNotBefore.IsZero() && !col.LeafNotAfter.IsZero() &&
			!col.TimestampedAt.Before(col.LeafNotBefore) && !col.TimestampedAt.After(col.LeafNotAfter)
		if inLeaf == strings.Contains(c.Name, "leaf") {
			t.Errorf("%s: collection time inside the leaf validity = %v", c.Name, inLeaf)
		}
	}
	if !cases[0].Credited || credited != 3 || len(cases) < 34 {
		t.Errorf("%d credited of %d vectors (base first), want 3 of at least 34: the base, the masked ancestor bind and the nsfs row", credited, len(cases))
	}
	for _, k := range []Check{CheckReceiptSignature, CheckRegistration, CheckTPMAttested, CheckProfile, CheckMounts, CheckReadback,
		CheckAgentMeasured, CheckSessionBinding, CheckReceiptTime, CheckCoverage} {
		if !named[k] {
			t.Errorf("no vector fails %s", k)
		}
	}
	for i, c := range cases {
		if !c.Credited {
			continue
		}
		var lb LaunchBoundary
		strict(t, docs[i]["inputs"].(map[string]any)["receipt"].(map[string]any)["statement"].(map[string]any)["predicate"], &lb)
		got := make([]string, 0, len(lb.Denied))
		for _, d := range lb.Denied {
			got = append(got, d.Path)
		}
		if want := slices.Sorted(slices.Values(RequiredDeniedPaths)); !slices.Equal(slices.Sorted(slices.Values(got)), want) {
			t.Errorf("%s: credited vector reads back %v, want exactly RequiredDeniedPaths %v", c.Name, got, want)
		}
	}
	for i, c := range cases {
		var lb LaunchBoundary
		strict(t, docs[i]["inputs"].(map[string]any)["receipt"].(map[string]any)["statement"].(map[string]any)["predicate"], &lb)
		if lb.Mounts.Status != "observed" || len(lb.Mounts.Agent) > MaxAgentMounts {
			continue
		}
		rooted := false
		for _, h := range lb.Mounts.HostCover {
			rooted = rooted || h.Point == "/"
			if !inCoverSet(h.Point, lb.Mounts.DeniedReal) {
				t.Errorf("%s: host_cover row %d at %s is neither on the chain to nor under a denied path", c.Name, h.ID, h.Point)
			}
		}
		if !rooted {
			t.Errorf("%s: host_cover has no / root, so the cover walk cannot start", c.Name)
		}
	}
	var base LaunchBoundary
	strict(t, docs[0]["inputs"].(map[string]any)["receipt"].(map[string]any)["statement"].(map[string]any)["predicate"], &base)
	resolved := map[string]bool{}
	for _, d := range base.Mounts.DeniedReal {
		resolved[d.Path] = true
	}
	for _, p := range RequiredDeniedPaths {
		if !resolved[p] {
			t.Errorf("the base resolves no real path for required denied path %s", p)
		}
	}
	if base.Mounts.PID != base.Session.MainPID {
		t.Errorf("the base mount table is for pid %d, the session for %d", base.Mounts.PID, base.Session.MainPID)
	}
	b, key := ins[0], ins[0].Registration.Predicate.Key
	der, err := base64.StdEncoding.DecodeString(key.SPKIDERB64)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := SPKIDigest(&testKey(t, "nodeevidence-test-node").PublicKey)
	st := docs[0]["inputs"].(map[string]any)["receipt"].(map[string]any)["statement"].(map[string]any)
	subj := st["subject"].([]any)
	session := subj[0].(map[string]any)["digest"].(map[string]any)["sha256"]
	node := subj[1].(map[string]any)["digest"].(map[string]any)["sha256"]
	if sum := sha256.Sum256(der); key.SPKISHA256 != want || hex.EncodeToString(sum[:]) != want ||
		b.Registration.Subjects[SubjectNodeKey] != want || node != want ||
		session != b.Collection.LeafSPKISHA256 || b.Collection.TenantID != b.Registration.Predicate.Node.TenantID {
		t.Fatal("the valid base's keys, subjects or tenant disagree")
	}
}

// pendingB4m names the credited vectors F1 refuses only because it does not
// read the agent's mount table back yet. Each must fail with exactly that one
// reason; B4m credits them and empties this list.
var pendingB4m = []string{"valid", "b4m-mounts-ancestor-bind-masked", "b4m-mounts-nsfs-root"}

// TestVerifyReplaysVectors: vectors.json is the final contract. Every vector
// gets its verdict, except pendingB4m, refused with the B4m reason alone.
func TestVerifyReplaysVectors(t *testing.T) {
	cases, ins, pols, _ := loadVectors(t)
	for _, n := range pendingB4m {
		if i := slices.IndexFunc(cases, func(c Vector) bool { return c.Name == n }); i < 0 || !cases[i].Credited {
			t.Errorf("pendingB4m names %s, which is not a credited vector", n)
		}
	}
	for i, c := range cases {
		r := Verify(ins[i], pols[i])
		if slices.Contains(pendingB4m, c.Name) {
			if r.Credited {
				t.Errorf("%s: credited, so B4m exists: delete it from pendingB4m", c.Name)
			}
			for _, f := range r.Failed {
				if f.Check != CheckMounts || !strings.HasPrefix(f.Reason, reasonB4mPending) {
					t.Errorf("%s: pending B4m must fail only for the unread mount table, got %s: %s", c.Name, f.Check, f.Reason)
				}
			}
			continue
		}
		if r.Credited != c.Credited {
			t.Errorf("%s: credited %v, want %v (failed %+v)", c.Name, r.Credited, c.Credited, r.Failed)
		}
		for _, k := range c.MustFail {
			if !slices.ContainsFunc(r.Failed, func(f Failure) bool { return f.Check == k }) {
				t.Errorf("%s: %s did not fail (failed %+v)", c.Name, k, r.Failed)
			}
		}
	}
}

// inCoverSet reports whether a host mount point is on the path from / to a
// denied real path, or at or below one.
func inCoverSet(point string, denied []DeniedReal) bool {
	for _, d := range denied {
		if point == "/" || point == d.Real || strings.HasPrefix(d.Real, point+"/") || strings.HasPrefix(point, d.Real+"/") {
			return true
		}
	}
	return false
}
