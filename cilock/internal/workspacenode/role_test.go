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

package workspacenode

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/workspacelink"
	"github.com/aflock-ai/rookery/cilock/internal/workspacelink/quiclink"
)

var b64 = base64.RawURLEncoding

// reflector answers every STUN Binding request with the sender's address,
// as the platform's does, minus the amplification check.
func reflector(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 20 {
				continue
			}
			ua := from.(*net.UDPAddr)
			out := make([]byte, 20, 32)
			binary.BigEndian.PutUint16(out[0:], 0x0101)
			binary.BigEndian.PutUint16(out[2:], 12)
			copy(out[4:20], buf[4:20]) // magic cookie and transaction id
			out = binary.BigEndian.AppendUint16(out, 0x0020)
			out = binary.BigEndian.AppendUint16(out, 8)
			out = append(out, 0, 1)
			out = binary.BigEndian.AppendUint16(out, uint16(ua.Port)^0x2112) //nolint:gosec // a port fits
			ip := ua.IP.To4()
			for i, c := range []byte{0x21, 0x12, 0xa4, 0x42} {
				out = append(out, ip[i]^c)
			}
			_, _ = pc.WriteTo(out, from)
		}
	}()
	return pc.LocalAddr().String()
}

// platform serves the grant JWKS and the poll: the first poll gets a grant
// naming the link key digest the node's proof claimed, later ones 204.
type platform struct {
	key   *mldsa.PrivateKey
	kid   string
	mu    sync.Mutex
	polls []map[string]any
	jwks  int
}

func (p *platform) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case JWKSPath:
			p.mu.Lock()
			p.jwks++
			key, kid := p.key, p.kid
			p.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
				{"kty": "AKP", "alg": workspacelink.GrantAlg, "kid": kid, "pub": b64.EncodeToString(key.PublicKey().Bytes())}}})
		case PollPath:
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			parts := strings.Split(in["proof"], ".")
			raw, _ := b64.DecodeString(parts[1])
			var c map[string]any
			_ = json.Unmarshal(raw, &c)
			p.mu.Lock()
			p.polls = append(p.polls, c)
			first := len(p.polls) == 1
			p.mu.Unlock()
			if !first {
				time.Sleep(50 * time.Millisecond)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			tok := p.grant(t, map[string]any{"jti": "grant-1", "workspace_id": c["workspace_id"], "node_key_digest": c["link_key_digest"],
				"agent_key_digest": linkDigest, "agent_endpoint": "198.51.100.9:50000", "sha": strings.Repeat("a", 40), "step": "test",
				"exp": float64(time.Now().Add(5 * time.Minute).Unix())})
			_ = json.NewEncoder(w).Encode(map[string]string{"token": tok, "grant_id": "grant-1", "expires_at": "2026-12-10T00:05:00Z"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (p *platform) grant(t *testing.T, cl map[string]any) string {
	t.Helper()
	p.mu.Lock()
	key, kid := p.key, p.kid
	p.mu.Unlock()
	h, _ := json.Marshal(map[string]any{"alg": workspacelink.GrantAlg, "kid": kid})
	c, _ := json.Marshal(cl)
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	sig, err := key.Sign(nil, []byte(in), &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64.EncodeToString(sig)
}

func mldsaKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// A role reflects its socket, polls naming that endpoint and its link key,
// and hands the grant it pulled to the puncher, whose node verifies it under
// the platform's keys and finds it is for this node.
func TestRolePullsAGrantForItsOwnLinkKey(t *testing.T) {
	p := &platform{key: mldsaKey(t), kid: "k1"}
	srv := p.serve(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	got := make(chan workspacelink.Grant, 1)
	r := &Role{
		Poller:    Poller{PlatformURL: srv.URL, TenantID: tenantID, WorkspaceID: workspaceID, NodeKey: nodeKey(t), HTTP: srv.Client()},
		Reflector: reflector(t),
		Dir:       t.TempDir(),
		Logf:      t.Logf,
		pulled: func(ctx context.Context, pu *quiclink.Puncher, token string) error {
			g, err := pu.Node.Verifier.Verify(ctx, token)
			if err == nil {
				_, err = pu.Node.CheckPulled(g)
			}
			if err != nil {
				t.Errorf("the pulled grant was refused: %v", err)
			}
			got <- g
			return nil
		},
	}
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx) }()
	var g workspacelink.Grant
	select {
	case g = <-got:
	case err := <-done:
		t.Fatalf("serve ended first: %v", err)
	case <-ctx.Done():
		t.Fatal("no grant was pulled")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
	p.mu.Lock()
	first := p.polls[0]
	p.mu.Unlock()
	if g.WorkspaceID != workspaceID || g.NodeKeyDigest != first["link_key_digest"] {
		t.Fatalf("grant %+v is not for the link key the poll named (%v)", g, first["link_key_digest"])
	}
	if ep, _ := first["node_endpoint"].(string); !strings.HasPrefix(ep, "127.0.0.1:") {
		t.Fatalf("the poll named %q, not the reflected endpoint", ep)
	}
}

// fakeTime is a clock whose waits advance it.
type fakeTime struct {
	mu  sync.Mutex
	now time.Time
}

func (f *fakeTime) clock() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now }

func (f *fakeTime) advance(_ context.Context, d time.Duration) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
	return true
}

// A grant signed under a key rotated a moment after the last read waits out
// the spacing and verifies; one the platform never signed still does not; and
// every read, whatever forced it, is at least jwksMinReread after the last.
func TestKeyCacheRereadsAfterARotationAndSpacesReads(t *testing.T) {
	p := &platform{key: mldsaKey(t), kid: "k1"}
	srv := p.serve(t)
	r := &Role{Poller: Poller{PlatformURL: srv.URL, HTTP: srv.Client()}}
	ft := &fakeTime{now: time.Unix(1_800_000_000, 0)}
	var at []time.Time
	kc := &keyCache{now: ft.clock, pause: ft.advance, fetch: func(ctx context.Context) (workspacelink.KeySet, error) {
		at = append(at, ft.clock())
		return r.jwks(ctx)
	}}
	cl := map[string]any{"jti": "g", "workspace_id": workspaceID, "node_key_digest": linkDigest, "agent_key_digest": linkDigest,
		"agent_endpoint": "198.51.100.9:50000", "sha": strings.Repeat("a", 40), "step": "test", "exp": float64(time.Now().Add(time.Minute).Unix())}
	if _, err := kc.Verify(context.Background(), p.grant(t, cl)); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.key, p.kid = mldsaKey(t), "k2"
	p.mu.Unlock()
	if _, err := kc.Verify(context.Background(), p.grant(t, cl)); err != nil {
		t.Fatalf("a grant under a key rotated just after the last read: %v", err)
	}
	forged := (&platform{key: mldsaKey(t), kid: "k2"}).grant(t, cl)
	for range 5 {
		if _, err := kc.Verify(context.Background(), forged); err == nil {
			t.Fatal("a grant under a key the platform never published verified")
		}
	}
	if len(at) != 7 {
		t.Fatalf("read the JWKS %d times, want 7 (first use, rotation, one per forged grant)", len(at))
	}
	for i := 1; i < len(at); i++ {
		if gap := at[i].Sub(at[i-1]); gap < jwksMinReread {
			t.Fatalf("read %d came %s after the one before, under %s", i, gap, jwksMinReread)
		}
	}
}

// A JWKS the role cannot read verifies nothing, and an outage costs the
// platform one read per interval however many grants arrive.
func TestKeyCacheFailsClosedAndBoundsAnOutage(t *testing.T) {
	ft := &fakeTime{now: time.Unix(1_800_000_000, 0)}
	reads := 0
	kc := &keyCache{now: ft.clock, pause: ft.advance, fetch: func(context.Context) (workspacelink.KeySet, error) {
		reads++
		return nil, fmt.Errorf("down")
	}}
	for range 10 {
		if _, err := kc.Verify(context.Background(), "a.b.c"); err == nil {
			t.Fatal("verified with no keys")
		}
	}
	if reads != 1 {
		t.Fatalf("10 grants during an outage read the JWKS %d times, want 1", reads)
	}
	ft.advance(context.Background(), jwksMinReread)
	if _, err := kc.Verify(context.Background(), "a.b.c"); err == nil || reads != 2 {
		t.Fatalf("after the interval: err %v, reads %d", err, reads)
	}
}

// Keys past their age are never used: once a refresh fails, a grant gets the
// failure, never a verification under keys the platform may have withdrawn.
func TestKeyCacheNeverUsesExpiredKeysAfterAFailedRefresh(t *testing.T) {
	p := &platform{key: mldsaKey(t), kid: "k1"}
	srv := p.serve(t)
	r := &Role{Poller: Poller{PlatformURL: srv.URL, HTTP: srv.Client()}}
	ft := &fakeTime{now: time.Unix(1_800_000_000, 0)}
	down := false
	kc := &keyCache{now: ft.clock, pause: ft.advance, fetch: func(ctx context.Context) (workspacelink.KeySet, error) {
		if down {
			return nil, fmt.Errorf("down")
		}
		return r.jwks(ctx)
	}}
	cl := map[string]any{"jti": "g", "workspace_id": workspaceID, "node_key_digest": linkDigest, "agent_key_digest": linkDigest,
		"agent_endpoint": "198.51.100.9:50000", "sha": strings.Repeat("a", 40), "step": "test", "exp": float64(time.Now().Add(time.Hour).Unix())}
	good := p.grant(t, cl)
	if _, err := kc.Verify(context.Background(), good); err != nil {
		t.Fatal(err)
	}
	down = true
	ft.advance(context.Background(), jwksMaxAge)
	for range 3 {
		if _, err := kc.Verify(context.Background(), good); err == nil {
			t.Fatal("a grant verified under keys past their age, with the refresh failing")
		}
	}
}

// A grant the cached set verifies is not held behind a forced read that is
// waiting out its interval.
func TestKeyCacheForcedReadDoesNotBlockCachedGrants(t *testing.T) {
	p := &platform{key: mldsaKey(t), kid: "k1"}
	srv := p.serve(t)
	r := &Role{Poller: Poller{PlatformURL: srv.URL, HTTP: srv.Client()}}
	ft := &fakeTime{now: time.Unix(1_800_000_000, 0)}
	release := make(chan struct{})
	waiting := make(chan struct{})
	kc := &keyCache{now: ft.clock, fetch: r.jwks, pause: func(ctx context.Context, d time.Duration) bool {
		close(waiting)
		<-release
		return ft.advance(ctx, d)
	}}
	cl := map[string]any{"jti": "g", "workspace_id": workspaceID, "node_key_digest": linkDigest, "agent_key_digest": linkDigest,
		"agent_endpoint": "198.51.100.9:50000", "sha": strings.Repeat("a", 40), "step": "test", "exp": float64(time.Now().Add(time.Hour).Unix())}
	good := p.grant(t, cl)
	if _, err := kc.Verify(context.Background(), good); err != nil {
		t.Fatal(err)
	}
	forged := (&platform{key: mldsaKey(t), kid: "k1"}).grant(t, cl)
	done := make(chan error, 1)
	go func() { _, err := kc.Verify(context.Background(), forged); done <- err }()
	<-waiting
	verified := make(chan error, 1)
	go func() { _, err := kc.Verify(context.Background(), good); verified <- err }()
	select {
	case err := <-verified:
		if err != nil {
			t.Fatalf("a cached grant during a forced read: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a cached grant waited behind a forced read")
	}
	close(release)
	if err := <-done; err == nil {
		t.Fatal("the forged grant verified")
	}
}

// A forced read that fails drops the cached set: a grant that verified under
// it a moment ago is refused until a read succeeds again.
func TestKeyCacheFailedForcedReadDropsTheSet(t *testing.T) {
	p := &platform{key: mldsaKey(t), kid: "k1"}
	srv := p.serve(t)
	r := &Role{Poller: Poller{PlatformURL: srv.URL, HTTP: srv.Client()}}
	ft := &fakeTime{now: time.Unix(1_800_000_000, 0)}
	down := false
	kc := &keyCache{now: ft.clock, pause: ft.advance, fetch: func(ctx context.Context) (workspacelink.KeySet, error) {
		if down {
			return nil, fmt.Errorf("down")
		}
		return r.jwks(ctx)
	}}
	cl := map[string]any{"jti": "g", "workspace_id": workspaceID, "node_key_digest": linkDigest, "agent_key_digest": linkDigest,
		"agent_endpoint": "198.51.100.9:50000", "sha": strings.Repeat("a", 40), "step": "test", "exp": float64(time.Now().Add(time.Hour).Unix())}
	good := p.grant(t, cl)
	if _, err := kc.Verify(context.Background(), good); err != nil {
		t.Fatal(err)
	}
	down = true
	forged := (&platform{key: mldsaKey(t), kid: "k1"}).grant(t, cl)
	if _, err := kc.Verify(context.Background(), forged); err == nil {
		t.Fatal("the forged grant verified")
	}
	if _, err := kc.Verify(context.Background(), good); err == nil {
		t.Fatal("a grant verified under a set whose refresh just failed")
	}
	down = false
	ft.advance(context.Background(), jwksMinReread)
	if _, err := kc.Verify(context.Background(), good); err != nil {
		t.Fatalf("after the platform answered again: %v", err)
	}
}

// A forced read cancelled while it waits out the interval read nothing, so
// the set it would have replaced still verifies a good grant at once.
func TestKeyCacheCancelledWaitKeepsTheSet(t *testing.T) {
	p := &platform{key: mldsaKey(t), kid: "k1"}
	srv := p.serve(t)
	r := &Role{Poller: Poller{PlatformURL: srv.URL, HTTP: srv.Client()}}
	ft := &fakeTime{now: time.Unix(1_800_000_000, 0)}
	kc := &keyCache{now: ft.clock, fetch: r.jwks, pause: func(context.Context, time.Duration) bool { return false }}
	cl := map[string]any{"jti": "g", "workspace_id": workspaceID, "node_key_digest": linkDigest, "agent_key_digest": linkDigest,
		"agent_endpoint": "198.51.100.9:50000", "sha": strings.Repeat("a", 40), "step": "test", "exp": float64(time.Now().Add(time.Hour).Unix())}
	good := p.grant(t, cl)
	if _, err := kc.Verify(context.Background(), good); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	forged := (&platform{key: mldsaKey(t), kid: "k1"}).grant(t, cl)
	if _, err := kc.Verify(ctx, forged); err == nil {
		t.Fatal("the forged grant verified")
	}
	if _, err := kc.Verify(context.Background(), good); err != nil {
		t.Fatalf("a good grant after a cancelled wait: %v", err)
	}
}
