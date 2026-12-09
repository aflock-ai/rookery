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

// jade:ring local

package nodeapprove

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const tenant = "8f0c7a52-3c1e-4d3e-9a59-2b0f1b7d6c11"

var (
	ekOnce sync.Once
	ekDER  []byte
)

func testEK(t *testing.T) []byte {
	t.Helper()
	ekOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		ekDER, err = x509.MarshalPKIXPublicKey(&k.PublicKey)
		require.NoError(t, err)
	})
	return ekDER
}

func sumHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// fakePlatform is the cilock-node device client's server side as §3 states
// it. Each poll takes the next scripted answer; the last one repeats.
type fakePlatform struct {
	mu        sync.Mutex
	codes     int
	polls     int
	answers   []answerSpec
	lastCode  map[string]any
	codeBlock chan struct{}
	ttl       int
	interval  int // the code answer's interval; 5 when zero
	approveEK string
	onPoll    func(n int) // runs before poll n (1-based) is answered
	// deliver adds the principal fields to a 200, from the last code request.
	deliver  func(code map[string]any) map[string]any
	page     string // with userCode, overrides what the code request answers
	userCode string
	// refuse, when set, is the code request's whole answer: no code issued.
	refuse *refusal
	// suites is discovery's enrollment_seal_suites; nil serves no discovery.
	suites []int
	// discoveryDown answers discovery 503.
	discoveryDown bool
}

type refusal struct {
	status           int
	err, description string
}

type answerSpec struct {
	status int
	err    string
}

var (
	pending  = answerSpec{http.StatusBadRequest, "authorization_pending"}
	slowDown = answerSpec{http.StatusBadRequest, "slow_down"}
	denied   = answerSpec{http.StatusBadRequest, "access_denied"}
	expired  = answerSpec{http.StatusBadRequest, "expired_token"}
	approved = answerSpec{status: http.StatusOK}
	outage   = answerSpec{http.StatusServiceUnavailable, ""}
)

func (f *fakePlatform) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case codePath:
			f.code(w, r)
		case tokenPath:
			f.token(w, r)
		case "/.well-known/judge-configuration":
			f.discovery(w)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (f *fakePlatform) code(w http.ResponseWriter, r *http.Request) {
	if f.codeBlock != nil {
		// Drain the body so the server notices the client hang up.
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-f.codeBlock:
		}
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	f.codes++
	if f.refuse != nil {
		rf := *f.refuse
		f.mu.Unlock()
		writeJSON(w, rf.status, map[string]string{"error": rf.err, "error_description": rf.description})
		return
	}
	f.lastCode = body
	n := f.codes
	f.mu.Unlock()
	ttl, interval := f.ttl, f.interval
	if ttl == 0 {
		ttl = 900
	}
	if interval == 0 {
		interval = 5
	}
	page, code := "http://"+r.Host+"/auth/node-approve", "WDJB-MJHT"
	if f.page != "" {
		page, code = f.page, f.userCode
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code": "dc-" + string(rune('0'+n)), "user_code": code,
		"verification_uri": page, "verification_uri_complete": page + "?user_code=" + code,
		"expires_in": ttl, "interval": interval,
	})
}

func (f *fakePlatform) token(w http.ResponseWriter, _ *http.Request) {
	f.mu.Lock()
	a := f.answers[min(f.polls, len(f.answers)-1)]
	f.polls++
	n, hook, deliver, code := f.polls, f.onPoll, f.deliver, f.lastCode
	f.mu.Unlock()
	if hook != nil {
		hook(n)
	}
	switch {
	case a.status == http.StatusOK:
		body := map[string]any{
			"token_type": "node-approval", "tenant_id": tenant, "tenant_name": "acme",
			"approval_id": "appr-1", "ek_spki_sha256": f.approveEK, "approval_gitoid": "gitoid:blob:sha256:ab",
		}
		if deliver != nil {
			for k, v := range deliver(code) {
				body[k] = v
			}
		}
		writeJSON(w, http.StatusOK, body)
	case a.err != "":
		writeJSON(w, a.status, map[string]string{"error": a.err})
	default:
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte("upstream unavailable"))
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// clock is a fake: every wait the client asks for advances it at once, and
// the waits are recorded so the poll cadence is asserted exactly.
type clock struct {
	mu    sync.Mutex
	now   time.Time
	waits []time.Duration
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.waits = append(c.waits, d)
	c.mu.Unlock()
	ch := make(chan time.Time, 1)
	ch <- c.now
	return ch
}

type rig struct {
	f      *fakePlatform
	clk    *clock
	c      *Client
	dir    string
	ev     Evidence
	shown  []Pending
	ekHash string
}

func newRig(t *testing.T, answers ...answerSpec) *rig {
	t.Helper()
	der := testEK(t)
	f := &fakePlatform{answers: answers, approveEK: sumHex(der)}
	srv := f.serve(t)
	clk := &clock{now: time.Date(2026, 10, 22, 12, 0, 0, 0, time.UTC)}
	return &rig{
		f: f, clk: clk, dir: filepath.Join(t.TempDir(), "setup"), ekHash: sumHex(der),
		c: &Client{BaseURL: srv.URL, Now: clk.Now, After: clk.After},
		ev: Evidence{TenantID: tenant, EKPublicDER: der, Host: "build-01", OS: "Ubuntu 24.04.1 LTS",
			Agent: AgentRequest{Name: "node build-01", TTLSeconds: 28800}},
	}
}

func (r *rig) wait(ctx context.Context) (*Approval, error) {
	return r.c.Wait(ctx, r.dir, r.ev, func(p Pending) { r.shown = append(r.shown, p) })
}

func (r *rig) hasPending(t *testing.T) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(r.dir, pendingFile))
	return err == nil
}

// Nobody approves: setup shows the code and the plain page (never the link
// that carries the code), polls every interval, and gives up exactly at the
// code's lifetime with the hint to run setup again.
func TestWaitWithNoApprovalShowsTheCodeAndExpiresAtTheTTL(t *testing.T) {
	r := newRig(t, pending)
	r.f.ttl = 60
	_, err := r.wait(context.Background())
	require.ErrorIs(t, err, ErrExpired)
	require.ErrorContains(t, err, "run cilock node setup again")
	require.Len(t, r.shown, 1)
	require.Equal(t, "WDJB-MJHT", r.shown[0].UserCode)
	require.Equal(t, r.c.BaseURL+"/auth/node-approve", r.shown[0].VerificationURI)
	require.Len(t, r.clk.waits, 12, "60 s of 5 s intervals")
	for _, w := range r.clk.waits {
		require.Equal(t, 5*time.Second, w)
	}
	require.Equal(t, 11, r.f.polls, "the poll at the deadline is not sent")
	require.False(t, r.hasPending(t), "an expired request is forgotten")
}

// The request carries the evidence §3 names, as client cilock-node, and
// only that: the platform parses the approval object strictly.
func TestWaitSendsTheNodeClientContract(t *testing.T) {
	r := newRig(t, approved)
	r.ev.EKCertDER = []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	_, err := r.wait(context.Background())
	require.NoError(t, err)
	require.Equal(t, ClientID, r.f.lastCode["client_id"])
	require.Equal(t, Scope, r.f.lastCode["scope"])
	approval := r.f.lastCode["approval"].(map[string]any)
	require.NotEmpty(t, approval["seal_pub"])
	require.NotEmpty(t, approval["state"])
	delete(approval, "seal_pub")
	delete(approval, "state")
	require.Equal(t, map[string]any{
		"kind": Kind, "tenant_id": tenant, "host": "build-01", "os": "Ubuntu 24.04.1 LTS",
		"ek_public_der_b64": base64.StdEncoding.EncodeToString(r.ev.EKPublicDER),
		"ek_cert_der_b64":   base64.StdEncoding.EncodeToString(r.ev.EKCertDER),
		"name":              "node build-01", "ttl_seconds": float64(28800),
	}, approval)

	r = newRig(t, approved)
	_, err = r.wait(context.Background())
	require.NoError(t, err)
	require.NotContains(t, r.f.lastCode["approval"], "ek_cert_der_b64", "no certificate, no field")
	require.NotContains(t, r.f.lastCode["approval"], "aws_instance_id", "no workspace claim, no field")

	// A workspace sends its instance id for the platform to verify.
	r = newRig(t, approved)
	r.ev.AWSInstanceID = "i-053c359ab31c43198"
	_, err = r.wait(context.Background())
	require.NoError(t, err)
	require.Equal(t, "i-053c359ab31c43198", r.f.lastCode["approval"].(map[string]any)["aws_instance_id"])
}

// Approval arrives mid-wait: the answer is returned, bound to this EK and
// tenant, and the request is kept so a setup killed before registering
// reads the same approval on resume.
func TestWaitReturnsTheApprovalWhenItArrives(t *testing.T) {
	r := newRig(t, pending, pending, approved)
	a, err := r.wait(context.Background())
	require.NoError(t, err)
	require.Equal(t, &Approval{TokenType: "node-approval", TenantID: tenant, TenantName: "acme", ApprovalID: "appr-1",
		EKSPKISHA256: r.ekHash, ApprovalGitoid: "gitoid:blob:sha256:ab"}, a)
	require.Equal(t, 3, r.f.polls)
	require.True(t, r.hasPending(t))

	r.shown = nil
	a, err = r.wait(context.Background())
	require.NoError(t, err, "a rerun after approval reads it again")
	require.Equal(t, "appr-1", a.ApprovalID)
	require.Equal(t, 1, r.f.codes, "the rerun resumed the same request")
	require.NoError(t, Clear(r.dir))
	require.False(t, r.hasPending(t))
}

func TestWaitStopsOnDenialAndExpiry(t *testing.T) {
	for name, a := range map[string]answerSpec{"denied": denied, "expired": expired} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, pending, a)
			_, err := r.wait(context.Background())
			if a == denied {
				require.ErrorIs(t, err, ErrDenied)
			} else {
				require.ErrorIs(t, err, ErrExpired)
			}
			require.Equal(t, 2, r.f.polls)
			require.False(t, r.hasPending(t), "a refused request is forgotten, so a rerun asks again")
		})
	}
}

// An approval for other bytes approves nothing here.
func TestWaitRefusesAnApprovalForAnotherEK(t *testing.T) {
	r := newRig(t, approved)
	r.f.approveEK = sumHex([]byte("someone else's EK"))
	a, err := r.wait(context.Background())
	require.Nil(t, a)
	require.ErrorContains(t, err, "this TPM's EK is "+r.ekHash)
}

// slow_down adds five seconds to this and every later poll (RFC 8628 §3.5).
func TestWaitSlowsDownWhenTold(t *testing.T) {
	r := newRig(t, slowDown, pending, slowDown, approved)
	_, err := r.wait(context.Background())
	require.NoError(t, err)
	require.Equal(t, []time.Duration{5 * time.Second, 10 * time.Second, 10 * time.Second, 15 * time.Second}, r.clk.waits)
}

// A failing platform is not an answer: the wait backs off, never reads it
// as approved, and resumes the normal interval once it recovers.
func TestWaitBacksOffWhileThePlatformFails(t *testing.T) {
	r := newRig(t, outage, outage, outage, outage, outage, pending, approved)
	a, err := r.wait(context.Background())
	require.NoError(t, err)
	require.Equal(t, "appr-1", a.ApprovalID)
	require.Equal(t, []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second,
		60 * time.Second, 60 * time.Second, 5 * time.Second}, r.clk.waits)

	r = newRig(t, outage)
	r.f.ttl = 120
	a, err = r.wait(context.Background())
	require.Nil(t, a)
	require.ErrorIs(t, err, ErrExpired, "an outage that outlasts the code ends as an expiry, not an approval")
	require.Equal(t, []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 45 * time.Second},
		r.clk.waits, "the last wait is cut to what is left of the lifetime")
}

// Backing off never polls faster than the platform's interval, even when
// that interval is longer than the backoff cap.
func TestWaitBackoffKeepsTheIntervalAsAFloor(t *testing.T) {
	r := newRig(t, outage, outage, pending, approved)
	r.f.interval = 70
	_, err := r.wait(context.Background())
	require.NoError(t, err)
	require.Equal(t, []time.Duration{70 * time.Second, 70 * time.Second, 70 * time.Second, 70 * time.Second}, r.clk.waits)

	r = newRig(t, slowDown, outage, approved)
	r.f.interval = 58
	_, err = r.wait(context.Background())
	require.NoError(t, err)
	require.Equal(t, []time.Duration{58 * time.Second, 63 * time.Second, 63 * time.Second}, r.clk.waits,
		"slow_down raised the interval past the cap; the backoff keeps it")
}

// An approval that lands after the code expired is an expiry: the request
// that carried it outlived the wait's bound.
func TestWaitRefusesAnAnswerThatLandsAfterExpiry(t *testing.T) {
	r := newRig(t, pending, approved)
	r.f.ttl = 12
	r.f.onPoll = func(n int) {
		if n == 2 {
			r.clk.mu.Lock()
			r.clk.now = r.clk.now.Add(5 * time.Second)
			r.clk.mu.Unlock()
		}
	}
	a, err := r.wait(context.Background())
	require.Nil(t, a)
	require.ErrorIs(t, err, ErrExpired)
}

// Ctrl-C while asking for a code writes nothing; Ctrl-C while waiting keeps
// the whole request, and the next run resumes it without a new code.
func TestWaitInterruptedIsSafeAndResumes(t *testing.T) {
	r := newRig(t, pending)
	block := make(chan struct{})
	r.f.codeBlock = block
	t.Cleanup(func() { close(block) })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := r.wait(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.False(t, r.hasPending(t), "no request was saved")
	require.Empty(t, r.shown, "no code was shown")

	r = newRig(t, pending, pending, pending, approved)
	ctx, cancel = context.WithCancel(context.Background())
	r.clk.waits = nil
	polls := 0
	r.c.After = func(d time.Duration) <-chan time.Time {
		if polls++; polls == 3 {
			cancel()
		}
		return r.clk.After(d)
	}
	_, err = r.wait(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.True(t, r.hasPending(t), "the request survives the interrupt")

	r.c.After = r.clk.After
	a, err := r.wait(context.Background())
	require.NoError(t, err)
	require.Equal(t, "appr-1", a.ApprovalID)
	require.Equal(t, 1, r.f.codes, "resumed, no second code")
	require.Len(t, r.shown, 2)
	require.Equal(t, r.shown[0], r.shown[1], "the same code is shown again")
}

// A saved request is resumed only while it is unexpired and names this EK.
// oldRequest is a saved request this rig would resume, with change applied.
func (r *rig) oldRequest(t *testing.T, change func(*Pending)) {
	t.Helper()
	p := &Pending{DeviceCode: "old", UserCode: "OLD1", VerificationURI: r.c.BaseURL + "/auth/node-approve",
		ExpiresAt: r.clk.now.Add(time.Hour), EKSPKISHA256: r.ekHash, Platform: r.c.BaseURL, TenantID: tenant}
	change(p)
	require.NoError(t, savePending(r.dir, p))
}

// The unchanged request resumes; one that differs in any dimension the
// request was opened against (EK, platform, tenant, lifetime) or that is no
// longer fit to show starts a new request, and the old code is never shown.
func TestWaitResumesOnlyItsOwnRequest(t *testing.T) {
	r := newRig(t, approved)
	r.oldRequest(t, func(*Pending) {})
	_, err := r.wait(context.Background())
	require.NoError(t, err)
	require.Zero(t, r.f.codes, "the same request resumes")
	require.Equal(t, "OLD1", r.shown[0].UserCode)

	for name, change := range map[string]func(*Pending){
		"expired":        func(p *Pending) { p.ExpiresAt = p.ExpiresAt.Add(-2 * time.Hour) },
		"another EK":     func(p *Pending) { p.EKSPKISHA256 = sumHex([]byte("other")) },
		"another host":   func(p *Pending) { p.Platform = "https://other.example.com" },
		"another tenant": func(p *Pending) { p.TenantID = "22222222-2222-2222-2222-222222222222" },
		"foreign page":   func(p *Pending) { p.VerificationURI = "https://other.example.com/auth/node-approve" },
		"unfit code":     func(p *Pending) { p.UserCode = "old\x1b[2J" },
		"no platform":    func(p *Pending) { p.Platform = "" },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, approved)
			r.oldRequest(t, change)
			_, err := r.wait(context.Background())
			require.NoError(t, err)
			require.Equal(t, 1, r.f.codes, "a new request")
			require.Equal(t, "WDJB-MJHT", r.shown[0].UserCode)
		})
	}
}

// A request file anyone else can read or swap is refused, not trusted.
func TestWaitRefusesUnsafeState(t *testing.T) {
	r := newRig(t, approved)
	require.NoError(t, os.MkdirAll(r.dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(r.dir, pendingFile), []byte("{}"), 0o644))
	_, err := r.wait(context.Background())
	require.ErrorContains(t, err, "private to its owner")
	require.Zero(t, r.f.codes)

	r = newRig(t, approved)
	require.NoError(t, os.MkdirAll(filepath.Dir(r.dir), 0o700))
	require.NoError(t, os.Symlink(t.TempDir(), r.dir))
	_, err = r.wait(context.Background())
	require.ErrorContains(t, err, "must be a directory private to its owner")
	require.Zero(t, r.f.codes, "refused before asking for a code")
}

func TestWaitRefusesPlainHTTPAndABadEK(t *testing.T) {
	r := newRig(t, approved)
	r.c.BaseURL = "http://platform.example.com"
	_, err := r.wait(context.Background())
	require.ErrorContains(t, err, "must be https")

	r = newRig(t, approved)
	r.ev.EKPublicDER = []byte("not der")
	_, err = r.wait(context.Background())
	require.ErrorContains(t, err, "not a DER public key")
	require.Zero(t, r.f.codes)

	// No tenant asked for would admit an answer in any tenant (#15010).
	r = newRig(t, approved)
	r.ev.TenantID = ""
	_, err = r.wait(context.Background())
	require.ErrorContains(t, err, "none was given")
	require.Zero(t, r.f.codes)
	_, err = decodeApproval([]byte(`{"token_type":"node-approval","tenant_id":"`+tenant+`","approval_id":"a","ek_spki_sha256":"e"}`), "e", "")
	require.ErrorContains(t, err, "not the requested")
	_, err = decodeApproval([]byte(`{"token_type":"node-approval","tenant_id":"other","approval_id":"a","ek_spki_sha256":"e"}`), "e", tenant)
	require.ErrorContains(t, err, "not the requested")
}

// The code and the page are what a person acts on: a page on another origin,
// or a "code" carrying terminal control bytes, is refused before it is shown.
func TestWaitRefusesACodeOrPageNotFitToShow(t *testing.T) {
	for name, tc := range map[string]struct{ page, code string }{
		"other origin":   {"https://evil.example/auth/node-approve", "WDJB-MJHT"},
		"other scheme":   {"https://HOST/auth/node-approve", "WDJB-MJHT"},
		"userinfo":       {"http://me@HOST/auth/node-approve", "WDJB-MJHT"},
		"control bytes":  {"http://HOST/auth/node-approve", "WDJB\x1b[2J"},
		"lowercase code": {"http://HOST/auth/node-approve", "wdjb-mjht"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, approved)
			host := strings.TrimPrefix(r.c.BaseURL, "http://")
			r.f.page, r.f.userCode = strings.ReplaceAll(tc.page, "HOST", host), tc.code
			_, err := r.wait(context.Background())
			require.Error(t, err)
			require.Empty(t, r.shown, "nothing was shown")
			require.False(t, r.hasPending(t), "nothing was saved")
		})
	}
}

// The device door refuses a code for an EK already approved in the tenant
// (#15242): setup learns it as ErrEKAlreadyApproved, with no code shown and
// nothing saved. Only that exact refusal maps; any other 400, or the same
// words under another status or error code, stays an ordinary refusal.
func TestWaitNamesAnEKAlreadyApproved(t *testing.T) {
	const desc = "ek_already_approved: this EK already has a live approval in this tenant; revoke it, or restore the node's state, before asking again"
	r := newRig(t, approved)
	r.f.refuse = &refusal{http.StatusBadRequest, "invalid_request", desc}
	_, err := r.wait(context.Background())
	require.ErrorIs(t, err, ErrEKAlreadyApproved)
	require.ErrorContains(t, err, "revoke it, or restore the node's state")
	require.Empty(t, r.shown, "no code is shown")
	require.False(t, r.hasPending(t), "nothing is saved to resume")
	require.Zero(t, r.f.polls)

	for name, rf := range map[string]refusal{
		"other description": {http.StatusBadRequest, "invalid_request", "node approval request: tenant_id must be a UUID"},
		"other error code":  {http.StatusBadRequest, "access_denied", desc},
		"other status":      {http.StatusServiceUnavailable, "invalid_request", desc},
		"code mid-text":     {http.StatusBadRequest, "invalid_request", "not ek_already_approved: x"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, approved)
			r.f.refuse = &rf
			_, err := r.wait(context.Background())
			require.Error(t, err)
			require.NotErrorIs(t, err, ErrEKAlreadyApproved)
			require.Empty(t, r.shown)
		})
	}
}
