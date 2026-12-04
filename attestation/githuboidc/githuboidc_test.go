// jade:ring local

package githuboidc

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/credguard"
)

func fast(t *testing.T) {
	t.Helper()
	old := RetryWaits
	RetryWaits = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { RetryWaits = old })
}

// A 503 then a 200 returns the 200: the single answer that failed v4.10.0's
// build leg no longer ends the step.
func TestDoRetriesA503ThenSucceeds(t *testing.T) {
	fast(t)
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) < 3 {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"value":"tok"}`))
	}))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := Do(srv.Client(), req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || atomic.LoadInt32(&calls) != 3 {
		t.Errorf("status %d after %d requests, want 200 after 3", resp.StatusCode, calls)
	}
}

// A persistent 5xx is returned after the bounded tries (fails closed), and a
// 4xx is never retried.
func TestDoFailsClosedAndDoesNotRetryARefusal(t *testing.T) {
	fast(t)
	var calls int32
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer down.Close()
	req, _ := http.NewRequest(http.MethodGet, down.URL, nil)
	resp, err := Do(down.Client(), req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || int(atomic.LoadInt32(&calls)) != len(RetryWaits)+1 {
		t.Errorf("status %d after %d requests, want 502 after %d", resp.StatusCode, calls, len(RetryWaits)+1)
	}

	atomic.StoreInt32(&calls, 0)
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		http.Error(w, "no", http.StatusForbidden)
	}))
	defer denied.Close()
	req, _ = http.NewRequest(http.MethodGet, denied.URL, nil)
	resp, err = Do(denied.Client(), req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || atomic.LoadInt32(&calls) != 1 {
		t.Errorf("a 403 was requested %d times, want 1", calls)
	}
}

// A request timeout is not retried: callers bound the request on purpose, and
// four tries would multiply that bound.
func TestDoDoesNotRetryATimeout(t *testing.T) {
	fast(t)
	var calls int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	client := &http.Client{Timeout: 100 * time.Millisecond}
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	if _, err := Do(client, req); err == nil { //nolint:bodyclose // error path
		t.Fatal("a stalled endpoint must time out")
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Errorf("a timeout was requested %d times, want 1", n)
	}
}

// A 503 whose body stalls is a timeout too: the headers arrive, so client.Do
// succeeds, and the drain is what times out. It must not be retried, or three
// stalled drains plus the waits multiply the caller's bound (Codex, #19618).
func TestDoDoesNotRetryAStalledRetryBody(t *testing.T) {
	fast(t)
	var calls int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusServiceUnavailable)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	client := &http.Client{Timeout: 100 * time.Millisecond}
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	start := time.Now()
	if _, err := Do(client, req); err == nil { //nolint:bodyclose // error path
		t.Fatal("a 503 whose body stalls must fail")
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Errorf("a stalled 503 body was requested %d times, want 1", n)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Do took %s on a stalled body, want about one client timeout", d)
	}
}

// A cleartext refusal from the credential guard (#24994) is not a connection
// error: every try is refused alike, so it is sent once.
func TestDoDoesNotRetryACleartextRefusal(t *testing.T) {
	fast(t)
	var calls int32
	tr := credguard.Guard(&http.Transport{})
	counting := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		atomic.AddInt32(&calls, 1)
		return tr.RoundTrip(r)
	})}
	req, _ := http.NewRequest(http.MethodGet, "http://plain.example.test/token", nil)
	req.Header.Set("Authorization", "bearer x")
	resp, err := Do(counting, req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, credguard.ErrCleartextCredential) || atomic.LoadInt32(&calls) != 1 {
		t.Errorf("err = %v after %d tries, want the refusal after 1", err, calls)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
