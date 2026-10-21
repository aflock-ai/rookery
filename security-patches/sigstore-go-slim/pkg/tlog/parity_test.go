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

package tlog_test

// The parity gate for this fork: upstream sigstore-go's pkg/tlog (the
// verbatim copy in internal/upstream, pinned by upstream_pin_test.go) and
// this fork's pkg/tlog, which parses Rekor v1 entries with rekorv1.go instead
// of rekor's Swagger models, must agree on every observable of a parsed entry
// and of inclusion verification, panics included. Error text is not compared:
// the fork's messages differ, its accept/reject decisions may not.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	v1 "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/rekor/pkg/util"
	"github.com/sigstore/sigstore/pkg/signature"
	sigdsse "github.com/sigstore/sigstore/pkg/signature/dsse"
	"github.com/transparency-dev/merkle/rfc6962"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	slim "github.com/sigstore/sigstore-go/pkg/tlog"
	upstream "github.com/sigstore/sigstore-go/pkg/tlog/internal/upstream"
)

func pkString(v any) string {
	switch k := v.(type) {
	case nil:
		return "nil"
	case *x509.Certificate:
		return "cert:" + hex.EncodeToString(k.Raw)
	default:
		b, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			return fmt.Sprintf("key:%T:%v", k, err)
		}
		return "key:" + hex.EncodeToString(b)
	}
}

func okErr(err error) string {
	if err == nil {
		return "ok"
	}
	return "err"
}

// observer is the read surface both packages share; the two Entry types are
// distinct, so each side is wrapped once.
type observer struct {
	parse     func(*v1.TransparencyLogEntry) (any, error)
	validate  func(any) error
	v2        func(any) bool
	hashed    func(any) ([]byte, string, bool)
	dssePH    func(any) ([]byte, bool)
	sig       func(any) []byte
	pub       func(any) any
	inclusion func(any, signature.Verifier) error
}

var up = observer{
	parse:     func(t *v1.TransparencyLogEntry) (any, error) { return upstream.ParseTransparencyLogEntry(t) },
	validate:  func(e any) error { return upstream.ValidateEntry(e.(*upstream.Entry)) },
	v2:        func(e any) bool { return e.(*upstream.Entry).IsRekorV2() },
	hashed:    func(e any) ([]byte, string, bool) { return e.(*upstream.Entry).GetHashedRekordDigest() },
	dssePH:    func(e any) ([]byte, bool) { return e.(*upstream.Entry).GetDssePayloadHash() },
	sig:       func(e any) []byte { return e.(*upstream.Entry).Signature() },
	pub:       func(e any) any { return e.(*upstream.Entry).PublicKey() },
	inclusion: func(e any, v signature.Verifier) error { return upstream.VerifyInclusion(e.(*upstream.Entry), v) },
}

var fork = observer{
	parse:     func(t *v1.TransparencyLogEntry) (any, error) { return slim.ParseTransparencyLogEntry(t) },
	validate:  func(e any) error { return slim.ValidateEntry(e.(*slim.Entry)) },
	v2:        func(e any) bool { return e.(*slim.Entry).IsRekorV2() },
	hashed:    func(e any) ([]byte, string, bool) { return e.(*slim.Entry).GetHashedRekordDigest() },
	dssePH:    func(e any) ([]byte, bool) { return e.(*slim.Entry).GetDssePayloadHash() },
	sig:       func(e any) []byte { return e.(*slim.Entry).Signature() },
	pub:       func(e any) any { return e.(*slim.Entry).PublicKey() },
	inclusion: func(e any, v signature.Verifier) error { return slim.VerifyInclusion(e.(*slim.Entry), v) },
}

func (o observer) observe(tle *v1.TransparencyLogEntry) (out string) {
	defer func() {
		if r := recover(); r != nil {
			out += "|panic"
		}
	}()
	e, err := o.parse(tle)
	if err != nil {
		return "parse-err"
	}
	out = "parse-ok"
	out += "|validate=" + okErr(o.validate(e))
	out += "|v2=" + fmt.Sprint(o.v2(e))
	d, a, ok := o.hashed(e)
	out += fmt.Sprintf("|hr=%x,%s,%v", d, a, ok)
	dp, ok2 := o.dssePH(e)
	out += fmt.Sprintf("|dp=%x,%v", dp, ok2)
	out += "|sig=" + hex.EncodeToString(o.sig(e))
	out += "|pk=" + pkString(o.pub(e))
	return out
}

func (o observer) include(tle *v1.TransparencyLogEntry, v signature.Verifier) (out string) {
	defer func() {
		if r := recover(); r != nil {
			out = "panic"
		}
	}()
	e, err := o.parse(tle)
	if err != nil {
		return "parse-err"
	}
	return okErr(o.inclusion(e, v))
}

type seed struct {
	name string
	tle  *v1.TransparencyLogEntry
	vfr  signature.Verifier // the log's key, when known
}

func logVerifier(logs map[string]*root.TransparencyLog, tle *v1.TransparencyLogEntry) signature.Verifier {
	if tle.GetLogId() == nil {
		return nil
	}
	l, ok := logs[hex.EncodeToString(tle.LogId.KeyId)]
	if !ok {
		return nil
	}
	v, err := signature.LoadVerifier(l.PublicKey, l.HashFunc)
	if err != nil {
		return nil
	}
	return v
}

// corpusSeeds: sigstore-go's public-good test bundles (real Rekor v1
// entries, hashedrekord and dsse, with inclusion proofs) and entries from a
// virtual Sigstore (hashedrekord, dsse and intoto, with and without proofs).
func corpusSeeds(t testing.TB) []seed {
	var out []seed
	goodRoot, err := root.NewTrustedRootFromPath("../testing/data/trusted-roots/public-good.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"othername.sigstore.json", "dsse.sigstore.json", "dsse-2sigs.sigstore.json", "sigstore.js@2.0.0-provenance.sigstore.json"} {
		raw, err := os.ReadFile(filepath.Join("../testing/data/bundles", name))
		if err != nil {
			t.Fatal(err)
		}
		var b protobundle.Bundle
		if err := protojson.Unmarshal(raw, &b); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for i, tle := range b.GetVerificationMaterial().GetTlogEntries() {
			out = append(out, seed{fmt.Sprintf("%s#%d", name, i), tle, logVerifier(goodRoot.RekorLogs(), tle)})
		}
	}
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	add := func(name string, e *ca.TestEntity, err error) {
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		entries, err := e.TlogEntries()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for i, en := range entries {
			tle := en.TransparencyLogEntry()
			out = append(out, seed{fmt.Sprintf("%s#%d", name, i), tle, logVerifier(vs.RekorLogs(), tle)})
		}
	}
	now := time.Now()
	e, err := vs.Sign("a@example.com", "https://issuer.example", []byte("artifact"))
	add("virtual hashedrekord", e, err)
	statement := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"a","digest":{"sha256":"` +
		strings.Repeat("0", 64) + `"}}],"predicateType":"https://example.com/p","predicate":{}}`)
	e, err = vs.AttestAtTime("a@example.com", "https://issuer.example", statement, now, true)
	add("virtual dsse with proof", e, err)
	e, err = vs.AttestAtTime("a@example.com", "https://issuer.example", statement, now, false)
	add("virtual dsse without proof", e, err)
	return out
}

// genSeeds builds bodies the corpus lacks: hashedrekord entries whose
// signature verifies over digests of every length under every algorithm
// label, and dsse/intoto entries carrying a signed envelope (the
// proposed-content paths, which run the envelope verification).
func genSeeds(t testing.TB) []seed {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	b64 := base64.StdEncoding.EncodeToString
	mk := func(kind, version string, body any) seed {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return seed{name: "generated " + kind, tle: &v1.TransparencyLogEntry{LogIndex: 1, LogId: &protocommon.LogId{KeyId: []byte("k")},
			IntegratedTime: 1, KindVersion: &v1.KindVersion{Kind: kind, Version: version}, CanonicalizedBody: raw}}
	}
	var out []seed
	for _, alg := range []string{"sha256", "sha384", "sha512", "SHA256", ""} {
		for _, n := range []int{31, 32, 48, 64} {
			d := make([]byte, n)
			if _, err := rand.Read(d); err != nil {
				t.Fatal(err)
			}
			sig, err := ecdsa.SignASN1(rand.Reader, priv, d)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, mk("hashedrekord", "0.0.1", map[string]any{"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": map[string]any{
				"data":      map[string]any{"hash": map[string]any{"algorithm": alg, "value": hex.EncodeToString(d)}},
				"signature": map[string]any{"content": b64(sig), "publicKey": map[string]any{"content": b64(pemKey)}},
			}}))
		}
	}
	sv, err := signature.LoadECDSASignerVerifier(priv, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	es, err := dsse.NewEnvelopeSigner(&sigdsse.SignerAdapter{SignatureSigner: sv})
	if err != nil {
		t.Fatal(err)
	}
	for _, pt := range []string{"application/vnd.in-toto+json", "text/plain"} {
		env, err := es.SignPayload(context.Background(), pt, []byte(`{"_type":"https://in-toto.io/Statement/v1"}`))
		if err != nil {
			t.Fatal(err)
		}
		envJSON, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, mk("dsse", "0.0.1", map[string]any{"apiVersion": "0.0.1", "kind": "dsse", "spec": map[string]any{
			"proposedContent": map[string]any{"envelope": string(envJSON), "verifiers": []any{b64(pemKey)}}}}))
		out = append(out, mk("intoto", "0.0.2", map[string]any{"apiVersion": "0.0.2", "kind": "intoto", "spec": map[string]any{
			"content": map[string]any{"envelope": map[string]any{"payloadType": pt, "payload": b64([]byte(env.Payload)),
				"signatures": []any{map[string]any{"keyid": "x", "sig": b64([]byte(env.Signatures[0].Sig)), "publicKey": b64(pemKey)}}}}}}))
	}
	return out
}

// mutateJSON yields structured mutations of a JSON document: every object
// key deleted and upper-cased, every value replaced by each hostile value,
// arrays emptied and nil-prefixed, every kind, trailing data, duplicate keys.
func mutateJSON(body []byte) [][]byte {
	doc, ok := decode(body)
	if !ok {
		return nil
	}
	var out [][]byte
	hostile := []any{nil, json.Number("1"), json.Number("123"), "", "AAAA", "!!", "c2hhMjU2", "sha256", "sha384", "sha512", "SHA256",
		[]any{}, []any{nil}, map[string]any{}, true, strings.Repeat("a", 64), strings.Repeat("0", 96), "0.0.1", "0.0.2", "0.0.1+x", "0.0.1-rc", "v0.0.1", "00.0.1"}
	emit := func(f func(any) any) {
		c, _ := decode(mustJSON(doc))
		if b, err := json.Marshal(f(c)); err == nil {
			out = append(out, b)
		}
	}
	var walk func(path []any, v any)
	walk = func(path []any, v any) {
		for _, h := range hostile {
			p := append([]any(nil), path...)
			emit(func(r any) any { return setAt(r, p, h) })
		}
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				p := append(append([]any(nil), path...), k)
				emit(func(r any) any { return editAt(r, p, func(m map[string]any, k string) { delete(m, k) }) })
				emit(func(r any) any {
					return editAt(r, p, func(m map[string]any, k string) { v := m[k]; delete(m, k); m[strings.ToUpper(k)] = v })
				})
				walk(p, x[k])
			}
		case []any:
			for i := range x {
				walk(append(append([]any(nil), path...), i), x[i])
			}
			p := append([]any(nil), path...)
			emit(func(r any) any { return setAt(r, p, []any{}) })
			emit(func(r any) any { return setAt(r, p, append([]any{nil}, x...)) })
		}
	}
	walk(nil, doc)
	for _, kind := range []string{"hashedrekord", "dsse", "intoto", "rekord", "Hashedrekord", ""} {
		emit(func(r any) any { return setAt(r, []any{"kind"}, kind) })
	}
	out = append(out, append(append([]byte(nil), body...), []byte(`{"trailing":1}`)...))
	out = append(out, bytes.Replace(body, []byte(`"spec"`), []byte(`"spec":null,"spec"`), 1))
	return out
}

func decode(b []byte) (any, bool) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	return v, d.Decode(&v) == nil
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func setAt(r any, path []any, v any) any {
	if len(path) == 0 {
		return v
	}
	switch x := r.(type) {
	case map[string]any:
		k, _ := path[0].(string)
		x[k] = setAt(x[k], path[1:], v)
	case []any:
		if i, _ := path[0].(int); i < len(x) {
			x[i] = setAt(x[i], path[1:], v)
		}
	}
	return r
}

// editAt applies f to the map holding the last path element.
func editAt(r any, path []any, f func(map[string]any, string)) any {
	if len(path) == 1 {
		if m, ok := r.(map[string]any); ok {
			f(m, path[0].(string))
		}
		return r
	}
	switch x := r.(type) {
	case map[string]any:
		k := path[0].(string)
		x[k] = editAt(x[k], path[1:], f)
	case []any:
		i := path[0].(int)
		x[i] = editAt(x[i], path[1:], f)
	}
	return r
}

func withBody(tle *v1.TransparencyLogEntry, body []byte) *v1.TransparencyLogEntry {
	c := proto.Clone(tle).(*v1.TransparencyLogEntry)
	c.CanonicalizedBody = body
	return c
}

func compareBodies(t *testing.T, seeds []seed) (n, parsed int) {
	t.Helper()
	mismatches := 0
	for _, s := range seeds {
		for _, b := range append([][]byte{s.tle.CanonicalizedBody}, mutateJSON(s.tle.CanonicalizedBody)...) {
			for _, kv := range []*v1.KindVersion{s.tle.KindVersion, {Kind: "hashedrekord", Version: "0.0.1"}, {Kind: "dsse", Version: "0.0.1"}, {Kind: "intoto", Version: "0.0.2"}} {
				tle := withBody(s.tle, b)
				tle.KindVersion = kv
				n++
				u, f := up.observe(tle), fork.observe(tle)
				if strings.HasPrefix(u, "parse-ok") {
					parsed++
				}
				if u != f {
					mismatches++
					if mismatches <= 10 {
						t.Errorf("%s: body %q\n upstream: %s\n fork:     %s", s.name, b, u, f)
					}
				}
			}
		}
	}
	return n, parsed
}

func TestParityCorpusBodies(t *testing.T) {
	n, parsed := compareBodies(t, corpusSeeds(t))
	if parsed == 0 {
		t.Fatal("no body parsed upstream: the corpus is not exercising the v1 parser")
	}
	t.Logf("bodies compared=%d parsed(upstream)=%d", n, parsed)
}

func TestParityGeneratedBodies(t *testing.T) {
	n, parsed := compareBodies(t, genSeeds(t))
	if parsed == 0 {
		t.Fatal("no generated body parsed upstream")
	}
	t.Logf("bodies compared=%d parsed(upstream)=%d", n, parsed)
}

// logSeeds are entries in a two-leaf log this test signs itself, so the
// checkpoint can be made to disagree with the proof: one whose signed
// checkpoint commits to the proof's root (accepted) and one whose validly
// signed checkpoint commits to a different root (refused only by the
// root-hash comparison).
func logSeeds(t testing.TB) []seed {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sv, err := signature.LoadECDSASignerVerifier(priv, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	body := genSeeds(t)[1].tle.CanonicalizedBody // hashedrekord, sha256, 32-byte digest
	h := rfc6962.DefaultHasher
	leaf0, leaf1 := h.HashLeaf(body), h.HashLeaf([]byte("another entry"))
	rootHash := h.HashChildren(leaf0, leaf1)
	var out []seed
	for _, c := range []struct {
		name string
		root []byte
	}{{"self-signed log", rootHash}, {"self-signed log, checkpoint over another root", h.HashChildren(leaf1, leaf0)}} {
		cp, err := util.CreateAndSignCheckpoint(context.Background(), "log.example", 1, 2, c.root, sv)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, seed{name: c.name, vfr: sv, tle: &v1.TransparencyLogEntry{
			LogIndex: 0, LogId: &protocommon.LogId{KeyId: []byte("k")}, IntegratedTime: 1,
			KindVersion: &v1.KindVersion{Kind: "hashedrekord", Version: "0.0.1"}, CanonicalizedBody: body,
			InclusionProof: &v1.InclusionProof{LogIndex: 0, TreeSize: 2, RootHash: rootHash, Hashes: [][]byte{leaf1},
				Checkpoint: &v1.Checkpoint{Envelope: string(cp)}},
		}})
	}
	return out
}

func TestParityInclusion(t *testing.T) {
	var n, accepted int
	for _, s := range append(corpusSeeds(t), logSeeds(t)...) {
		ip := s.tle.GetInclusionProof()
		if s.vfr == nil || ip == nil || ip.Checkpoint == nil {
			continue
		}
		variants := []*v1.TransparencyLogEntry{s.tle}
		mod := func(f func(c *v1.TransparencyLogEntry)) {
			c := proto.Clone(s.tle).(*v1.TransparencyLogEntry)
			f(c)
			variants = append(variants, c)
		}
		for i := range ip.Hashes {
			mod(func(c *v1.TransparencyLogEntry) { c.InclusionProof.Hashes[i][0] ^= 1 })
		}
		mod(func(c *v1.TransparencyLogEntry) { c.InclusionProof.Hashes = nil })
		mod(func(c *v1.TransparencyLogEntry) { c.InclusionProof.LogIndex++ })
		mod(func(c *v1.TransparencyLogEntry) { c.InclusionProof.LogIndex = -1 })
		mod(func(c *v1.TransparencyLogEntry) { c.InclusionProof.TreeSize++ })
		mod(func(c *v1.TransparencyLogEntry) { c.InclusionProof.TreeSize = 0 })
		mod(func(c *v1.TransparencyLogEntry) { c.InclusionProof.RootHash[0] ^= 1 })
		mod(func(c *v1.TransparencyLogEntry) { c.InclusionProof.RootHash = nil })
		mod(func(c *v1.TransparencyLogEntry) { c.CanonicalizedBody = append(c.CanonicalizedBody, ' ') })
		env := ip.Checkpoint.Envelope
		for i := 0; i < len(env); i += 7 {
			mod(func(c *v1.TransparencyLogEntry) {
				b := []byte(env)
				b[i] ^= 0x20
				c.InclusionProof.Checkpoint.Envelope = string(b)
			})
		}
		lines := strings.Split(env, "\n")
		for i := range lines {
			mod(func(c *v1.TransparencyLogEntry) {
				l := append([]string(nil), lines...)
				c.InclusionProof.Checkpoint.Envelope = strings.Join(append(l[:i], l[i+1:]...), "\n")
			})
			mod(func(c *v1.TransparencyLogEntry) {
				l := append([]string(nil), lines...)
				c.InclusionProof.Checkpoint.Envelope = strings.Join(append(l[:i+1], l[i:]...), "\n")
			})
		}
		for _, l := range lines {
			if !strings.HasPrefix(l, "\u2014 ") {
				continue
			}
			f := strings.Fields(l)
			raw, err := base64.StdEncoding.DecodeString(f[len(f)-1])
			if err != nil || len(raw) == 0 {
				continue
			}
			for _, at := range []int{0, 3, 4, len(raw) - 1} {
				mod(func(c *v1.TransparencyLogEntry) {
					r := append([]byte(nil), raw...)
					r[at] ^= 1
					nl := strings.Join(append(append([]string(nil), f[:len(f)-1]...), base64.StdEncoding.EncodeToString(r)), " ")
					c.InclusionProof.Checkpoint.Envelope = strings.Replace(env, l, nl, 1)
				})
			}
		}
		for _, v := range variants {
			n++
			u, f := up.include(v, s.vfr), fork.include(v, s.vfr)
			if u == "ok" {
				accepted++
			}
			if u != f {
				t.Errorf("%s: upstream=%s fork=%s", s.name, u, f)
			}
		}
	}
	if accepted == 0 {
		t.Fatal("no inclusion proof verified upstream: the seeds are not exercising inclusion")
	}
	t.Logf("inclusion variants compared=%d accepted(upstream)=%d", n, accepted)
}

// FuzzParityBody: seeds run as unit tests in the ring; `go test -fuzz
// FuzzParityBody` explores further.
func FuzzParityBody(f *testing.F) {
	for _, s := range append(corpusSeeds(f), genSeeds(f)...) {
		f.Add(s.tle.CanonicalizedBody, s.tle.KindVersion.GetKind(), s.tle.KindVersion.GetVersion())
	}
	f.Fuzz(func(t *testing.T, body []byte, kind, version string) {
		tle := &v1.TransparencyLogEntry{
			LogIndex: 1, LogId: &protocommon.LogId{KeyId: []byte("k")}, IntegratedTime: 1,
			KindVersion: &v1.KindVersion{Kind: kind, Version: version}, CanonicalizedBody: body,
		}
		if u, s := up.observe(tle), fork.observe(tle); u != s {
			t.Fatalf("body %q kind %q version %q\n upstream: %s\n fork:     %s", body, kind, version, u, s)
		}
	})
}
