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

package nodeleaf

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

const (
	tenant = "0b3d1e27-0000-4000-8000-000000000001"
	reg    = "5e9a0c11-0000-4000-8000-000000000003"
	nodeID = "spiffe://td.example/tenant/" + tenant + "/node/7d1c5a52-0000-4000-8000-000000000002"
)

// opaque hides the private key behind crypto.Signer, as the TPM does.
type opaque struct{ k *ecdsa.PrivateKey }

func (o opaque) Public() crypto.PublicKey { return o.k.Public() }
func (o opaque) Sign(r io.Reader, d []byte, h crypto.SignerOpts) ([]byte, error) {
	return o.k.Sign(r, d, h)
}

// rig is the platform's two node doors as judge-api implements them
// (judge-api/cmd/server/cmd/handlers_node_credential_exchange.go) and a
// Fulcio that certifies the key a request names with the token's subject as
// its URI SAN. It refuses what the real door refuses, so a pass names the
// contract, not the client.
type rig struct {
	t       *testing.T
	srv     *httptest.Server
	fulcio  *httptest.Server
	key     opaque
	now     atomic.Int64 // unix seconds
	leafTTL time.Duration
	// notBeforeAhead puts the leaf's NotBefore this far after the rig's clock
	// (default: a minute before it).
	notBeforeAhead time.Duration

	mu        sync.Mutex
	nonces    map[string]bool
	exchanges int
	leaves    int
	answerID  string // the spiffe_id the exchange answers; nodeID by default
	refuse    bool
	fulcioSAN string // "" certifies the token's subject
	tokens    []string
	// hold, when set, parks every nonce request until it is closed, after
	// telling entered that one arrived.
	hold, entered chan struct{}
}

func newRig(t *testing.T) *rig {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	r := &rig{t: t, key: opaque{k}, nonces: map[string]bool{}, leafTTL: 10 * time.Minute, notBeforeAhead: -time.Minute, answerID: nodeID}
	r.now.Store(time.Now().Unix())
	mux := http.NewServeMux()
	mux.HandleFunc(PathNonce, r.nonce)
	mux.HandleFunc(Path, r.exchange)
	r.srv = httptest.NewServer(mux)
	r.fulcio = httptest.NewServer(http.HandlerFunc(r.signingCert))
	t.Cleanup(r.srv.Close)
	t.Cleanup(r.fulcio.Close)
	return r
}

func (r *rig) clock() time.Time { return time.Unix(r.now.Load(), 0) }

func (r *rig) nonce(w http.ResponseWriter, q *http.Request) {
	if q.Method != http.MethodGet || q.URL.Query().Get("tenant_id") != tenant || q.URL.Query().Get("registration_id") != reg {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if r.hold != nil {
		r.entered <- struct{}{}
		<-r.hold
	}
	r.mu.Lock()
	n := "nonce-" + string(rune('a'+len(r.nonces)))
	r.nonces[n] = false
	r.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{"nonce": n, "ttl_seconds": 60})
}

func (r *rig) exchange(w http.ResponseWriter, q *http.Request) {
	var req struct {
		TenantID       string `json:"tenant_id"`
		RegistrationID string `json:"registration_id"`
		Nonce          string `json:"nonce"`
		Proof          string `json:"proof"`
	}
	dec := json.NewDecoder(q.Body)
	dec.DisallowUnknownFields()
	if q.Method != http.MethodPost || dec.Decode(&req) != nil || req.TenantID != tenant || req.RegistrationID != reg {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	spent, issued := r.nonces[req.Nonce]
	if r.refuse || !issued || spent || !r.proofOK(req.Proof, req.Nonce) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"agent_credential_rejected"}`))
		return
	}
	r.nonces[req.Nonce] = true
	r.exchanges++
	claims, _ := json.Marshal(map[string]any{"sub": r.answerID, "aud": "sigstore", "exp": r.clock().Add(5 * time.Minute).Unix()})
	token := "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".c2ln"
	_ = json.NewEncoder(w).Encode(map[string]string{"spiffe_id": r.answerID, "token": token})
}

// proofOK is the door's proof check: header exactly alg ES256 and typ, the
// node key's raw r||s signature, and every claim naming this request.
func (r *rig) proofOK(proof, nonce string) bool {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return false
	}
	hdr, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	body, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(sig) != 64 || string(hdr) != `{"alg":"ES256","typ":"node-exchange+jwt"}` {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&r.key.k.PublicKey, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return false
	}
	var c struct {
		Nonce, Htm, Htu, RegistrationID string
		Iat                             int64
	}
	var raw map[string]any
	if json.Unmarshal(body, &raw) != nil {
		return false
	}
	c.Nonce, _ = raw["nonce"].(string)
	c.Htm, _ = raw["htm"].(string)
	c.Htu, _ = raw["htu"].(string)
	c.RegistrationID, _ = raw["registration_id"].(string)
	iat, _ := raw["iat"].(float64)
	return c.Nonce == nonce && c.Htm == http.MethodPost && c.Htu == r.srv.URL+Path && c.RegistrationID == reg &&
		time.Duration(absI(r.now.Load()-int64(iat)))*time.Second < time.Minute
}

func absI(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}

func (r *rig) signingCert(w http.ResponseWriter, q *http.Request) {
	var body struct {
		Credentials struct {
			Token string `json:"oidcIdentityToken"`
		} `json:"credentials"`
		PublicKeyRequest struct {
			PublicKey struct {
				Content string `json:"content"`
			} `json:"publicKey"`
			ProofOfPossession []byte `json:"proofOfPossession"`
		} `json:"publicKeyRequest"`
	}
	if json.NewDecoder(q.Body).Decode(&body) != nil {
		http.Error(w, "bad", http.StatusBadRequest)
		return
	}
	r.mu.Lock()
	r.tokens = append(r.tokens, body.Credentials.Token)
	r.leaves++
	san := r.fulcioSAN
	r.mu.Unlock()
	parts := strings.Split(body.Credentials.Token, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct{ Sub string }
	_ = json.Unmarshal(raw, &c)
	if san == "" {
		san = c.Sub
	}
	block, _ := pem.Decode([]byte(body.PublicKeyRequest.PublicKey.Content))
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(r.t, err)
	// Fulcio's proof of possession: the key's signature over the SHA-256 of
	// the token's subject. A leaf is issued only for a key that proved it.
	ecPub, ok := pub.(*ecdsa.PublicKey)
	sum := sha256.Sum256([]byte(c.Sub))
	if !ok || !ecdsa.VerifyASN1(ecPub, sum[:], body.PublicKeyRequest.ProofOfPossession) {
		http.Error(w, `{"message":"proof of possession"}`, http.StatusBadRequest)
		return
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: r.clock().Add(-time.Hour),
		NotAfter: r.clock().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	u, _ := url.Parse(san)
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: r.clock().Add(r.notBeforeAhead),
		NotAfter: r.clock().Add(r.leafTTL), KeyUsage: x509.KeyUsageDigitalSignature, URIs: []*url.URL{u}}, ca, pub, caKey)
	require.NoError(r.t, err)
	chain := []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))}
	_ = json.NewEncoder(w).Encode(map[string]any{"signedCertificateEmbeddedSct": map[string]any{"chain": map[string]any{"certificates": chain}}})
}

func (r *rig) source() *Source {
	return &Source{BaseURL: r.srv.URL, FulcioURL: r.fulcio.URL, HTTP: r.srv.Client(), Node: r.key, Tenant: tenant, RegistrationID: reg, Now: r.clock}
}

func leafOf(t *testing.T, s cryptoutil.Signer) *x509.Certificate {
	t.Helper()
	b, ok := s.(cryptoutil.TrustBundler)
	require.True(t, ok)
	return b.Certificate()
}

// The leaf certifies the node key, carries exactly the node ID as its one
// URI SAN, and signs through the node key; the proof the door accepted was
// made over a fresh nonce, this door's URL and the registration.
func TestLeafCertifiesTheNodeKeyUnderTheNodeID(t *testing.T) {
	r := newRig(t)
	s, err := r.source().Leaf(context.Background())
	require.NoError(t, err)
	cert := leafOf(t, s)
	require.Len(t, cert.URIs, 1)
	require.Equal(t, nodeID, cert.URIs[0].String())
	want, _ := x509.MarshalPKIXPublicKey(&r.key.k.PublicKey)
	require.Equal(t, want, cert.RawSubjectPublicKeyInfo)
	sig, err := s.Sign(strings.NewReader("receipt"))
	require.NoError(t, err)
	sum := sha256.Sum256([]byte("receipt"))
	require.True(t, ecdsa.VerifyASN1(&r.key.k.PublicKey, sum[:], sig))
	require.Equal(t, 1, r.exchanges)
	require.Equal(t, 1, r.leaves)
}

// A leaf is reused while at least MinValidity of it remains, and replaced
// (one more exchange, one more leaf) once less remains.
func TestLeafIsCachedUntilTwoMinutesRemain(t *testing.T) {
	r := newRig(t)
	src := r.source()
	first, err := src.Leaf(context.Background())
	require.NoError(t, err)
	r.now.Add(int64((10*time.Minute - MinValidity - time.Second) / time.Second))
	again, err := src.Leaf(context.Background())
	require.NoError(t, err)
	require.Same(t, first, again)
	require.Equal(t, 1, r.exchanges)
	r.now.Add(2)
	next, err := src.Leaf(context.Background())
	require.NoError(t, err)
	require.NotSame(t, first, next)
	require.Equal(t, 2, r.exchanges)
	require.Equal(t, 2, r.leaves)
}

func TestConcurrentCallersShareOneExchange(t *testing.T) {
	r := newRig(t)
	src := r.source()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := src.Leaf(context.Background())
			require.NoError(t, err)
		}()
	}
	wg.Wait()
	require.Equal(t, 1, r.exchanges)
}

// Nothing the platform or Fulcio answers is believed without a check.
func TestLeafRefusals(t *testing.T) {
	other := "spiffe://td.example/tenant/9a3d1e27-0000-4000-8000-000000000009/node/7d1c5a52-0000-4000-8000-000000000002"
	for name, tc := range map[string]struct {
		arrange func(*rig)
		want    string
	}{
		"the door refuses":                {func(r *rig) { r.refuse = true }, "refused"},
		"the answer names another tenant": {func(r *rig) { r.answerID = other }, "tenant"},
		"the answer is not a node id": {func(r *rig) {
			r.answerID = "spiffe://td.example/tenant/" + tenant + "/agent/7d1c5a52-0000-4000-8000-000000000002"
		}, "node SPIFFE"},
		"the leaf carries another name":        {func(r *rig) { r.fulcioSAN = other }, "SAN"},
		"the leaf is shorter than MinValidity": {func(r *rig) { r.leafTTL = time.Minute }, "validity"},
		"the leaf is not valid yet":            {func(r *rig) { r.notBeforeAhead = 5 * time.Minute }, "validity"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			tc.arrange(r)
			s, err := r.source().Leaf(context.Background())
			require.Nil(t, s)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

// A refusal is not cached: the next call asks again.
func TestARefusalIsNotCached(t *testing.T) {
	r := newRig(t)
	src := r.source()
	r.refuse = true
	_, err := src.Leaf(context.Background())
	require.Error(t, err)
	r.mu.Lock()
	r.refuse = false
	r.mu.Unlock()
	_, err = src.Leaf(context.Background())
	require.NoError(t, err)
}

// The source refuses a platform URL that would send the proof in clear.
func TestSourceRefusesAnInsecurePlatform(t *testing.T) {
	r := newRig(t)
	src := r.source()
	src.BaseURL = "http://platform.example"
	_, err := src.Leaf(context.Background())
	require.ErrorContains(t, err, "https")
}

// A node clock that steps back past a held leaf's NotBefore must not keep
// signing under it: the next call asks for a leaf again.
func TestAClockStepBackPastNotBeforeDropsTheCachedLeaf(t *testing.T) {
	r := newRig(t)
	src := r.source()
	first, err := src.Leaf(context.Background())
	require.NoError(t, err)
	r.now.Add(-int64(5 * time.Minute / time.Second))
	again, err := src.Leaf(context.Background())
	require.NoError(t, err)
	require.NotSame(t, first, again)
	require.Equal(t, 2, r.exchanges)
}

// The token goes to Fulcio too, so Fulcio is held to the platform's rule.
func TestSourceRefusesAnInsecureFulcio(t *testing.T) {
	r := newRig(t)
	src := r.source()
	src.FulcioURL = "http://fulcio.example"
	_, err := src.Leaf(context.Background())
	require.ErrorContains(t, err, "https")
	require.Zero(t, r.exchanges, "no exchange is made for a Fulcio the token cannot safely reach")
}

// MinValidity is inclusive: a leaf with exactly that much left is kept, and one
// second less is replaced.
func TestALeafWithExactlyMinValidityLeftIsKept(t *testing.T) {
	r := newRig(t)
	src := r.source()
	first, err := src.Leaf(context.Background())
	require.NoError(t, err)
	r.now.Add(int64((10*time.Minute - MinValidity) / time.Second))
	kept, err := src.Leaf(context.Background())
	require.NoError(t, err)
	require.Same(t, first, kept)
	r.now.Add(1)
	replaced, err := src.Leaf(context.Background())
	require.NoError(t, err)
	require.NotSame(t, first, replaced)
}

// A caller that arrives while another's exchange is in flight waits only as
// long as its own context allows.
func TestAWaitingCallerHonoursItsContext(t *testing.T) {
	r := newRig(t)
	r.hold, r.entered = make(chan struct{}), make(chan struct{}, 1)
	src := r.source()
	first := make(chan error, 1)
	go func() {
		_, err := src.Leaf(context.Background())
		first <- err
	}()
	<-r.entered
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	s, err := src.Leaf(ctx)
	require.Nil(t, s)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	close(r.hold)
	require.NoError(t, <-first)
	require.Equal(t, 1, r.exchanges)
}

// The first leaf fixes whose leaves the source hands out. A later change to
// the platform, Fulcio, node key, tenant or registration is refused, whether
// or not a leaf is still cached, rather than mixing two identities.
func TestSourceIdentityIsFixedByTheFirstLeaf(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for name, change := range map[string]func(*Source){
		"platform":     func(s *Source) { s.BaseURL += "/" },
		"fulcio":       func(s *Source) { s.FulcioURL += "/" },
		"node key":     func(s *Source) { s.Node = opaque{other} },
		"tenant":       func(s *Source) { s.Tenant = "9a3d1e27-0000-4000-8000-000000000009" },
		"registration": func(s *Source) { s.RegistrationID = "6e9a0c11-0000-4000-8000-000000000004" },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			src := r.source()
			_, err := src.Leaf(context.Background())
			require.NoError(t, err)
			change(src)
			s, err := src.Leaf(context.Background())
			require.Nil(t, s)
			require.ErrorContains(t, err, "changed")
			r.now.Add(int64(time.Hour / time.Second))
			_, err = src.Leaf(context.Background())
			require.ErrorContains(t, err, "changed")
			require.Equal(t, 1, r.exchanges)
		})
	}
}

// The same key behind a new crypto.Signer value is the same identity.
func TestTheSameNodeKeyAgainIsNotAChange(t *testing.T) {
	r := newRig(t)
	src := r.source()
	first, err := src.Leaf(context.Background())
	require.NoError(t, err)
	src.Node = opaque{r.key.k}
	again, err := src.Leaf(context.Background())
	require.NoError(t, err)
	require.Same(t, first, again)
}
