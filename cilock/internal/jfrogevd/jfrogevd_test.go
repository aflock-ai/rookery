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

package jfrogevd

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/ociattach"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle/bundletest"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/stretchr/testify/require"
)

const token = "s3cr3t-token-value"

// fakeJFrog is the JFrog Platform as its API reference describes it
// (deployEvidence, getEvidenceBySubject, deleteEvidence, the trusted keys API,
// AQL, and the docker endpoint's X-Artifactory-Docker-Registry header), with
// the behaviour jfrog-cli-evidence relies on: a keyid is a trusted-key alias,
// an unknown one is 400 "not found", and an empty one is stored unverified.
type fakeJFrog struct {
	t        *testing.T
	mu       sync.Mutex
	hex      string
	keys     map[string]*ecdsa.PublicKey // alias -> key
	keyType  map[string]string
	records  map[string][]record // subject -> records
	n        int
	listKeys int // status for GET trusted keys; 0 means 200
	bodies   []map[string]any
	// hook, when set, sees every request first, outside the lock, so it may
	// make requests of its own; true means it answered.
	hook func(w http.ResponseWriter, r *http.Request) bool
}

type record struct {
	view map[string]any
	file []byte
	sig  string
}

const subject = "docker-local/app/sha256:%s/manifest.json"

func newFake(t *testing.T, hex string) (*fakeJFrog, *httptest.Server) {
	f := &fakeJFrog{t: t, hex: hex, keys: map[string]*ecdsa.PublicKey{}, keyType: map[string]string{}, records: map[string][]record{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"message": msg}}})
}

func (f *fakeJFrog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	hook := f.hook
	f.mu.Unlock()
	if hook != nil && hook(w, r) {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+token {
		writeErr(w, 401, "Bad Credentials")
		return
	}
	sub := fmt.Sprintf(subject, f.hex)
	body, _ := io.ReadAll(r.Body)
	p := r.URL.Path
	switch {
	case r.Method == http.MethodHead && p == "/v2/docker-local/app/manifests/sha256:"+f.hex:
		w.Header().Set("X-Artifactory-Docker-Registry", "docker-local")
	case r.Method == http.MethodPost && p == "/artifactory/api/search/aql":
		require.Contains(f.t, string(body), `"repo":"docker-local"`)
		require.Contains(f.t, string(body), fmt.Sprintf(`"sha256":%q`, f.hex))
		// AQL's $match is a prefix: answer as a loose query would, with
		// neighbouring images that hold the same digest.
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]string{
			{"repo": "docker-local", "path": "app/sha256:" + f.hex, "name": "manifest.json"},
			{"repo": "docker-local", "path": "app/sha256:" + f.hex, "name": "sha256__layer"},
			{"repo": "docker-local", "path": "app-backup/sha256:" + f.hex, "name": "manifest.json"},
			{"repo": "docker-local", "path": "app/sub/sha256:" + f.hex, "name": "manifest.json"},
			{"repo": "docker-remote", "path": "app/sha256:" + f.hex, "name": "manifest.json"},
		}})
	case r.Method == http.MethodGet && p == "/artifactory/api/security/keys/trusted":
		if f.listKeys != 0 {
			writeErr(w, f.listKeys, "Forbidden")
			return
		}
		var ks []map[string]string
		for a := range f.keys {
			ks = append(ks, map[string]string{"alias": a, "type": f.keyType[a], "kid": "k1"})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": ks})
	case r.Method == http.MethodPost && p == "/artifactory/api/security/keys/trusted":
		var in map[string]string
		require.NoError(f.t, json.Unmarshal(body, &in))
		blk, _ := pem.Decode([]byte(in["key"]))
		require.NotNil(f.t, blk, "the key goes in the key field")
		pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
		require.NoError(f.t, err)
		f.keys[in["alias"]] = pub.(*ecdsa.PublicKey)
		f.keyType[in["alias"]] = "ecdsa"
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]string{"alias": in["alias"]})
	case r.Method == http.MethodPost && p == "/evidence/api/v1/subject/"+sub:
		f.deploy(w, sub, body)
	case r.Method == http.MethodGet && p == "/evidence/api/v1/subject/"+sub:
		var views []map[string]any
		for _, rec := range f.records[sub] {
			views = append(views, rec.view)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"evidence": views})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/artifactory/"):
		for _, rec := range f.records[sub] {
			if "/artifactory/"+rec.view["uri"].(string) == p {
				_, _ = w.Write(rec.file)
				return
			}
		}
		writeErr(w, 404, "not found")
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/evidence/api/v1/evidence/"+sub+"/"):
		nm := strings.TrimPrefix(p, "/evidence/api/v1/evidence/"+sub+"/")
		var keep []record
		for _, rec := range f.records[sub] {
			if rec.view["name"] != nm {
				keep = append(keep, rec)
			}
		}
		f.records[sub] = keep
		w.WriteHeader(204)
	default:
		writeErr(w, 404, "no route "+r.Method+" "+p)
	}
}

func (f *fakeJFrog) deploy(w http.ResponseWriter, sub string, body []byte) {
	var env struct {
		Payload     string `json:"payload"`
		PayloadType string `json:"payloadType"`
		Signatures  []struct {
			KeyID string `json:"keyid"`
			Sig   string `json:"sig"`
		} `json:"signatures"`
	}
	var raw map[string]any
	require.NoError(f.t, json.Unmarshal(body, &raw))
	f.bodies = append(f.bodies, raw)
	if mt, _ := raw["mediaType"].(string); strings.HasPrefix(mt, "application/vnd.dev.sigstore.bundle") {
		// A Sigstore bundle: the deployEvidence body auto-detected by its
		// mediaType. Stored, and not verified by alias.
		var b struct {
			DSSE struct {
				Signatures []struct {
					Sig string `json:"sig"`
				} `json:"signatures"`
			} `json:"dsseEnvelope"`
		}
		require.NoError(f.t, json.Unmarshal(body, &b))
		env.Signatures = append(env.Signatures, struct {
			KeyID string `json:"keyid"`
			Sig   string `json:"sig"`
		}{Sig: b.DSSE.Signatures[0].Sig})
		f.store(w, sub, body, env.Signatures[0].KeyID, env.Signatures[0].Sig, false)
		return
	}
	require.NoError(f.t, json.Unmarshal(body, &env))
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil || len(env.Signatures) == 0 {
		writeErr(w, 400, "malformed body")
		return
	}
	s := env.Signatures[0]
	for _, rec := range f.records[sub] {
		if rec.sig == s.Sig {
			writeErr(w, 409, "Evidence already exists for the specified subject")
			return
		}
	}
	verified := false
	if s.KeyID != "" {
		key, ok := f.keys[strings.TrimSuffix(s.KeyID, ";PS256")]
		if !ok {
			writeErr(w, 400, "not found")
			return
		}
		sig, _ := base64.StdEncoding.DecodeString(s.Sig)
		pae := fmt.Sprintf("DSSEv1 %d %s %d %s", len(env.PayloadType), env.PayloadType, len(payload), payload)
		h := sha256.Sum256([]byte(pae))
		verified = ecdsa.VerifyASN1(key, h[:], sig)
	}
	f.store(w, sub, body, s.KeyID, s.Sig, verified)
}

func (f *fakeJFrog) store(w http.ResponseWriter, sub string, body []byte, keyid, sig string, verified bool) {
	f.n++
	nm := fmt.Sprintf("evd-%d.json", f.n)
	view := map[string]any{
		"repository": "docker-local", "path": strings.TrimPrefix(sub, "docker-local/"), "name": nm,
		"uri": "docker-local/.evidence/x/" + nm, "verified": verified,
		"signing_key": map[string]string{"alias": keyid},
		"signatures":  []map[string]string{{"keyid": keyid, "sig": sig}},
	}
	f.records[sub] = append(f.records[sub], record{view: view, file: body, sig: sig})
	w.WriteHeader(201)
	_ = json.NewEncoder(w).Encode(view)
}

func pubPEM(t *testing.T, k *ecdsa.PrivateKey) string {
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

type fixture struct {
	f   *fakeJFrog
	c   Client
	d   name.Digest
	tsa *bundletest.TSA
	key *ecdsa.PrivateKey
}

func setup(t *testing.T) fixture {
	hex := strings.Repeat("ab", 32)
	f, srv := newFake(t, hex)
	d, err := name.NewDigest(strings.TrimPrefix(srv.URL, "http://") + "/docker-local/app@sha256:" + hex)
	require.NoError(t, err)
	tsa := bundletest.NewTSA(t)
	_, key := bundletest.Signed(t, tsa, hex, bundletest.VSAType, map[string]any{})
	return fixture{f: f, c: Client{URL: srv.URL, Token: token}, d: d, tsa: tsa, key: key}
}

// vsa signs a VSA at tv and has the authority timestamp it then too, so its
// RFC 3161 genTime agrees with timeVerified and --replace can order it (8e).
func (x fixture) vsa(t *testing.T, result string, tv time.Time) dsse.Envelope {
	return bundletest.SignedBy(t, x.key, x.tsa.At(tv), strings.TrimPrefix(x.d.DigestStr(), "sha256:"), bundletest.VSAType,
		map[string]any{"verificationResult": result, "timeVerified": tv.Format(time.RFC3339Nano)})
}

func TestAttachSendsTheKeyidAsTheRegisteredAlias(t *testing.T) {
	x := setup(t)
	env := x.vsa(t, "PASSED", time.Now())
	alias := env.Signatures[0].KeyID

	_, err := Attach(context.Background(), x.c, x.d, env, Options{})
	require.ErrorContains(t, err, fmt.Sprintf("no trusted key with alias %q", alias))
	require.ErrorContains(t, err, "cilock attach jfrog-key register")
	require.Empty(t, x.f.bodies, "nothing is sent that JFrog would refuse")

	require.NoError(t, x.c.RegisterKey(context.Background(), alias, pubPEM(t, x.key)))
	res, err := Attach(context.Background(), x.c, x.d, env, Options{})
	require.NoError(t, err)
	require.Equal(t, []Result{{Subject: fmt.Sprintf(subject, x.f.hex), Alias: alias, Verified: true, Name: "evd-1.json"}}, res,
		"one subject: the manifest.json, not the layer AQL also matched")

	body := x.f.bodies[0]
	require.ElementsMatch(t, []string{"payload", "payloadType", "signatures"}, keys(body), "only the documented DSSE fields")
	sig := body["signatures"].([]any)[0].(map[string]any)
	require.ElementsMatch(t, []string{"keyid", "sig"}, keys(sig), "timestamps and certificates are not sent")
	require.Equal(t, alias, sig["keyid"])
}

func TestAttachAgainIsConfirmedByTheSignature(t *testing.T) {
	x := setup(t)
	env := x.vsa(t, "PASSED", time.Now())
	require.NoError(t, x.c.RegisterKey(context.Background(), env.Signatures[0].KeyID, pubPEM(t, x.key)))
	_, err := Attach(context.Background(), x.c, x.d, env, Options{})
	require.NoError(t, err)
	res, err := Attach(context.Background(), x.c, x.d, env, Options{})
	require.NoError(t, err, "a 409 for the same signature is the same evidence")
	require.True(t, res[0].Verified)
}

func TestAttachWithAnAliasOverride(t *testing.T) {
	x := setup(t)
	env := x.vsa(t, "PASSED", time.Now())
	require.NoError(t, x.c.RegisterKey(context.Background(), "adobe-kms", pubPEM(t, x.key)))
	res, err := Attach(context.Background(), x.c, x.d, env, Options{Alias: "adobe-kms"})
	require.NoError(t, err)
	require.Equal(t, "adobe-kms", res[0].Alias)
	require.True(t, res[0].Verified, "the keyid is outside what the signature covers")
}

func TestAttachWhenTheKeyListIsForbiddenLetsJFrogDecide(t *testing.T) {
	x := setup(t)
	x.f.listKeys = 403
	env := x.vsa(t, "PASSED", time.Now())
	_, err := Attach(context.Background(), x.c, x.d, env, Options{})
	require.ErrorContains(t, err, "400 not found")
	require.ErrorContains(t, err, "not a trusted key alias")
}

func TestAttachRefusesAnEmptyKeyid(t *testing.T) {
	x := setup(t)
	env := x.vsa(t, "PASSED", time.Now())
	env.Signatures[0].KeyID = ""
	_, err := Attach(context.Background(), x.c, x.d, env, Options{})
	require.ErrorContains(t, err, "stores evidence with no keyid unverified")
}

func TestReplaceRemovesOnlyOlderVSAs(t *testing.T) {
	x := setup(t)
	now := time.Now()
	older, newer, newest := x.vsa(t, "PASSED", now.Add(-2*time.Hour)), x.vsa(t, "FAILED", now.Add(-time.Hour)), x.vsa(t, "PASSED", now)
	require.NoError(t, x.c.RegisterKey(context.Background(), older.Signatures[0].KeyID, pubPEM(t, x.key)))
	sub := fmt.Sprintf(subject, x.f.hex)
	names := func() []string {
		left := make([]string, 0, len(x.f.records[sub]))
		for _, r := range x.f.records[sub] {
			left = append(left, r.view["name"].(string))
		}
		return left
	}
	_, err := Attach(context.Background(), x.c, x.d, older, Options{})
	require.NoError(t, err)
	_, err = Attach(context.Background(), x.c, x.d, newer, Options{Replace: true})
	require.NoError(t, err)
	require.Equal(t, []string{"evd-2.json"}, names(), "the older PASSED goes")
	_, err = Attach(context.Background(), x.c, x.d, newest, Options{Replace: true})
	require.NoError(t, err)
	require.Equal(t, []string{"evd-3.json"}, names(), "the FAILED goes once a newer PASSED supersedes it")
}

// A --replace older than a record already on the subject deploys nothing,
// so the older PASSED never sits beside the newer FAILED.
func TestReplaceOfAStaleVerdictDeploysNothing(t *testing.T) {
	x := setup(t)
	now := time.Now()
	older, newer := x.vsa(t, "PASSED", now.Add(-time.Hour)), x.vsa(t, "FAILED", now)
	require.NoError(t, x.c.RegisterKey(context.Background(), newer.Signatures[0].KeyID, pubPEM(t, x.key)))
	_, err := Attach(context.Background(), x.c, x.d, newer, Options{Replace: true})
	require.NoError(t, err)

	_, err = Attach(context.Background(), x.c, x.d, older, Options{Replace: true})
	require.ErrorIs(t, err, ociattach.ErrStaleVerdict)
	sub := fmt.Sprintf(subject, x.f.hex)
	require.Len(t, x.f.records[sub], 1, "only the newer FAILED")
	require.Len(t, x.f.bodies, 1, "the stale verdict was never sent")

	_, err = Attach(context.Background(), x.c, x.d, older, Options{})
	require.NoError(t, err, "without --replace attach only adds")
	require.Len(t, x.f.records[sub], 2)
}

// A record deployed as a Sigstore bundle nests its envelope under
// dsseEnvelope. --replace reads it all the same: an older bundle is pruned by
// a newer envelope. A bundle is stored unverified, so it neither deletes the
// verified envelope it postdates nor makes that envelope stale
// (TestAnUnverifiedRecordNeverOutranksAVerifiedOne).
func TestReplaceReadsBundleRecords(t *testing.T) {
	x := setup(t)
	now := time.Now()
	older, mid, newest := x.vsa(t, "PASSED", now.Add(-2*time.Hour)), x.vsa(t, "FAILED", now.Add(-time.Hour)), x.vsa(t, "PASSED", now)
	require.NoError(t, x.c.RegisterKey(context.Background(), older.Signatures[0].KeyID, pubPEM(t, x.key)))
	sub := fmt.Sprintf(subject, x.f.hex)

	_, err := Attach(context.Background(), x.c, x.d, older, Options{Bundle: true})
	require.NoError(t, err)
	_, err = Attach(context.Background(), x.c, x.d, mid, Options{Replace: true})
	require.NoError(t, err)
	require.Len(t, x.f.records[sub], 1, "the older bundle is pruned")
	require.Equal(t, "evd-2.json", x.f.records[sub][0].view["name"])

	_, err = Attach(context.Background(), x.c, x.d, newest, Options{Bundle: true, Replace: true})
	require.ErrorContains(t, err, "evd-2.json is verified by JFrog")
	require.Len(t, x.f.records[sub], 2, "the newer bundle is attached and the verified envelope stays")
	_, err = Attach(context.Background(), x.c, x.d, mid, Options{Replace: true})
	require.NoError(t, err, "the unverified bundle does not make the verified envelope stale")
}

// A bundle is not verified by alias, so a keyless envelope with no keyid can
// still go as one.
func TestABundleNeedsNoKeyid(t *testing.T) {
	x := setup(t)
	env := x.vsa(t, "PASSED", time.Now())
	env.Signatures[0].KeyID = ""
	_, err := Attach(context.Background(), x.c, x.d, env, Options{Bundle: true})
	require.NoError(t, err)
	_, err = Attach(context.Background(), x.c, x.d, env, Options{})
	require.ErrorContains(t, err, "no keyid", "an ordinary DSSE upload still needs one")
}

// The repository key is stripped from the reference only in the repository
// path method; on a subdomain host the reference is the image alone, even
// when its first segment equals the repository key.
func TestImagePath(t *testing.T) {
	for _, tc := range []struct {
		repository string
		pathMethod bool
		want, err  string
	}{
		{"docker-local/app", true, "app", ""},
		{"docker-local/team/app", true, "team/app", ""},
		{"docker-local/app", false, "docker-local/app", ""},
		{"app", false, "app", ""},
		{"other/app", true, "", "should begin with its repository"},
		{"docker-local", true, "", "should begin with its repository"},
	} {
		got, err := imagePath(tc.repository, "docker-local", tc.pathMethod)
		if tc.err != "" {
			require.ErrorContains(t, err, tc.err, tc.repository)
			continue
		}
		require.NoError(t, err)
		require.Equal(t, tc.want, got, tc.repository)
	}
}

func TestABundleIsSentWithoutAnAliasAndReportedUnverified(t *testing.T) {
	x := setup(t)
	res, err := Attach(context.Background(), x.c, x.d, x.vsa(t, "PASSED", time.Now()), Options{Bundle: true})
	require.NoError(t, err, "no trusted key is needed: JFrog does not verify a bundle by alias")
	require.False(t, res[0].Verified)
	require.True(t, strings.HasPrefix(x.f.bodies[0]["mediaType"].(string), "application/vnd.dev.sigstore.bundle"))
}

func TestTheTokenNeverAppearsInAnError(t *testing.T) {
	x := setup(t)
	x.c.URL = "http://127.0.0.1:1/" + token // an unreachable URL carrying the token
	_, err := Attach(context.Background(), x.c, x.d, x.vsa(t, "PASSED", time.Now()), Options{})
	require.Error(t, err)
	require.NotContains(t, err.Error(), token)
}

// AQL's prefix match also finds app-backup/, app/sub/ and another
// repository's app/ holding the same digest; only this image's own manifest
// is a subject, so attach and --replace never touch the others.
func TestSubjectsKeepsOnlyThisImage(t *testing.T) {
	x := setup(t)
	got, err := x.c.Subjects(context.Background(), x.d)
	require.NoError(t, err)
	require.Equal(t, []string{fmt.Sprintf(subject, x.f.hex)}, got)
}

func TestOfImage(t *testing.T) {
	for folder, want := range map[string]bool{
		"app/1.0": true, "app/sha256:ab": true,
		"app": false, "app/": false, "app-backup/1.0": false, "app/sub/1.0": false, "apps/1.0": false,
	} {
		require.Equal(t, want, ofImage(folder, "app"), folder)
	}
}

// An image reference names the host the docker HEAD goes to; the token goes
// only to the platform's host or one the caller listed.
func TestTheTokenGoesOnlyToANamedRegistry(t *testing.T) {
	x := setup(t)
	var seen []string
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		w.WriteHeader(404)
	}))
	t.Cleanup(decoy.Close)
	host := strings.TrimPrefix(decoy.URL, "http://")
	d, err := name.NewDigest(host + "/docker-local/app@" + x.d.DigestStr())
	require.NoError(t, err)

	_, err = x.c.Subjects(context.Background(), d)
	require.ErrorContains(t, err, "is not sent to it")
	_, err = Attach(context.Background(), x.c, d, x.vsa(t, "PASSED", time.Now()), Options{Bundle: true})
	require.ErrorContains(t, err, "is not sent to it")
	require.Empty(t, seen, "no request reached the unnamed host")

	x.c.RegistryHosts = []string{strings.ToUpper(host)}
	_, err = x.c.Subjects(context.Background(), d)
	require.Error(t, err, "the decoy is not Artifactory")
	require.Equal(t, []string{"Bearer " + token}, seen, "a listed host is reached")
}

func TestRegistryTrusted(t *testing.T) {
	c := Client{RegistryHosts: []string{"acme-docker.jfrog.io"}}
	for _, tc := range []struct {
		base, host string
		want       bool
	}{
		{"https://acme.jfrog.io", "acme.jfrog.io", true},
		{"https://acme.jfrog.io", "ACME.jfrog.io:443", true},
		{"https://acme.jfrog.io:443", "acme.jfrog.io", true},
		{"https://acme.jfrog.io", "acme-docker.jfrog.io", true},
		{"https://acme.jfrog.io", "acme.jfrog.io:8443", false},
		{"https://acme.jfrog.io", "acme.jfrog.io.evil.example", false},
		{"https://acme.jfrog.io", "evil.example", false},
		{"http://acme.jfrog.io", "acme.jfrog.io:443", false},
		{"https://acme.jfrog.io", "", false},
		{"acme.jfrog.io", "acme.jfrog.io", false}, // no scheme: no host to compare
	} {
		base, err := url.Parse(tc.base)
		require.NoError(t, err)
		require.Equal(t, tc.want, c.registryTrusted(base, tc.host), "%s %s", tc.base, tc.host)
	}
}

func rsaCertPEM(t *testing.T) []byte {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// With the key list forbidden JFrog still reads a bare alias as RS256, so an
// RSA signature (PSS, as cilock makes it) must carry ;PS256 on that path too.
func TestAnRSASignatureIsMarkedPSSWhenTheKeyListIsForbidden(t *testing.T) {
	x := setup(t)
	x.f.listKeys = 403
	env := x.vsa(t, "PASSED", time.Now())
	env.Signatures[0].Certificate = rsaCertPEM(t)
	_, err := Attach(context.Background(), x.c, x.d, env, Options{})
	require.Error(t, err, "the fake holds no such key")
	require.Len(t, x.f.bodies, 1)
	sig := x.f.bodies[0]["signatures"].([]any)[0].(map[string]any)
	require.Equal(t, env.Signatures[0].KeyID+";PS256", sig["keyid"])
}

func TestSignedWithRSA(t *testing.T) {
	x := setup(t)
	ecSig := x.vsa(t, "PASSED", time.Now()).Signatures[0]
	rsaLike := make([]byte, 256)
	_, err := rand.Read(rsaLike)
	require.NoError(t, err)
	rsaLike[0] = 0x01 // not a DER SEQUENCE

	for _, tc := range []struct {
		name   string
		sig    dsse.Signature
		keys   map[string]string
		listed bool
		want   bool
		err    string
	}{
		{"listed rsa", ecSig, map[string]string{"a": "RSA"}, true, true, ""},
		{"listed ecdsa", ecSig, map[string]string{"a": "ECDSA"}, true, false, ""},
		{"listed, alias absent", ecSig, map[string]string{}, true, false, "no trusted key"},
		{"rsa certificate", dsse.Signature{Signature: ecSig.Signature, Certificate: rsaCertPEM(t)}, nil, false, true, ""},
		{"bad certificate", dsse.Signature{Signature: ecSig.Signature, Certificate: []byte("junk")}, nil, false, false, "not PEM"},
		{"der ecdsa", ecSig, nil, false, false, ""},
		{"rsa-sized", dsse.Signature{Signature: rsaLike}, nil, false, true, ""},
		{"ed25519-sized", dsse.Signature{Signature: make([]byte, 64)}, nil, false, false, ""},
		{"unknown", dsse.Signature{Signature: make([]byte, 10)}, nil, false, false, "cannot tell"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := signedWithRSA(tc.sig, tc.keys, tc.listed, "a")
			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
