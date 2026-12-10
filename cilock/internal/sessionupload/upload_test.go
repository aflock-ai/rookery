// jade:ring local

package sessionupload

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestPutSpeaksTheUploadContract(t *testing.T) {
	captureRevision := int64(12)
	obj := []byte("segment object")
	sum := sha256.Sum256(obj)
	r := &Request{
		Session: "0b7f2a4e-1c3d-5e6f-8a9b-0c1d2e3f4a5b", Epoch: 2, From: 3, To: 7,
		TreeRoot: strings.Repeat("cd", 32), Frontier: []string{strings.Repeat("11", 32), strings.Repeat("22", 32)},
		Repository: "github.com/acme/app", Node: "none", StartedAt: "2026-12-10T01:02:03.000000004Z",
		Nonce: strings.Repeat("ab", 16), SHA256: hex.EncodeToString(sum[:]), Object: obj, CaptureRevision: &captureRevision,
	}
	var got *http.Request
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		got = req
		body, _ = io.ReadAll(req.Body)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	res, err := Put(context.Background(), srv.Client(), srv.URL+"/", "tok", r)
	if res != Stored || err != nil {
		t.Fatalf("Put = %s, %v", res, err)
	}
	if got.Method != http.MethodPut || got.URL.Path != "/api/agent-sessions/"+r.Session+"/epochs/2/segments/3-7" {
		t.Fatalf("%s %s", got.Method, got.URL.Path)
	}
	want := map[string]string{
		"Authorization":        "Bearer tok",
		"X-Segment-Sha256":     r.SHA256,
		"X-Tree-Size":          "7",
		"X-Tree-Root":          r.TreeRoot,
		"X-Tree-Frontier":      r.Frontier[0] + "," + r.Frontier[1],
		"X-Repository":         "github.com/acme/app",
		"X-Session-Node":       "none",
		"X-Session-Started-At": r.StartedAt,
		"X-Session-Nonce":      r.Nonce,
		"X-Capture-Revision":   "12",
	}
	for k, v := range want {
		if got.Header.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, got.Header.Get(k), v)
		}
	}
	if string(body) != string(obj) {
		t.Fatal("the body is not the object")
	}

	r.From, r.Frontier = 0, nil
	if _, err := Put(context.Background(), srv.Client(), srv.URL, "tok", r); err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Header["X-Tree-Frontier"]; ok {
		t.Fatal("a segment from record 0 carries a frontier header")
	}

	// No consent revision: nothing goes on the wire.
	got = nil
	r.CaptureRevision = nil
	if res, err := Put(context.Background(), srv.Client(), srv.URL, "tok", r); res != Refused || err == nil || got != nil {
		t.Fatalf("a segment with no capture revision: %s, %v, sent %v", res, err, got != nil)
	}
}

func TestPutClassifiesEveryAnswer(t *testing.T) {
	for status, want := range map[int]Result{
		200: Stored, 201: Stored, 403: CaptureOff, 404: Unavailable, 405: Unavailable,
		400: Refused, 409: Refused, 413: Refused, 422: Refused,
		401: Retry, 408: Retry, 429: Retry, 500: Retry, 502: Retry, 503: Retry, 302: Retry,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		c := srv.Client()
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		got, err := Put(context.Background(), c, srv.URL, "tok", &Request{Session: "s", To: 1, CaptureRevision: new(int64)})
		srv.Close()
		if got != want || (want == Stored) != (err == nil) {
			t.Errorf("%d: %s, %v; want %s", status, got, err, want)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close()
	if got, _ := Put(context.Background(), http.DefaultClient, srv.URL, "tok", &Request{Session: "s", To: 1, CaptureRevision: new(int64)}); got != Retry {
		t.Errorf("no answer: %s, want %s", got, Retry)
	}
}

func TestStateRoundTrips(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.upload")
	if s, err := LoadState(path); err != nil || !reflect.DeepEqual(s, State{}) {
		t.Fatalf("missing state: %+v, %v", s, err)
	}
	rev := int64(4)
	want := State{Epoch: 1, Uploaded: 9, Platform: "https://p", Withheld: true, CaptureRevision: &rev}
	if err := SaveState(path, want); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadState(path); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v", got, err)
	}
}
