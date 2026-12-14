// jade:ring local

package archivista

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/evidenceseal"
)

// TestCountersignaturesReadsTheDeliveryPath: the client requests the path the
// server mounts, under the same base as /download, with the session's headers,
// and returns the strictly parsed records.
func TestCountersignaturesReadsTheDeliveryPath(t *testing.T) {
	gid := strings.Repeat("ab", 32)
	var gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"countersignatures":[{"statement":"s","signature":"AQ==","public_key":"Ag=="}]}`))
	}))
	defer srv.Close()

	h := http.Header{}
	h.Set("Authorization", "Bearer t")
	d, err := New(srv.URL+"/archivista", WithHeaders(h)).Countersignatures(context.Background(), gid)
	if err != nil {
		t.Fatal(err)
	}
	if want := "/archivista" + evidenceseal.DeliveryPath + gid; gotPath != want {
		t.Fatalf("path %q, want %q", gotPath, want)
	}
	if gotAuth != "Bearer t" {
		t.Fatalf("authorization %q", gotAuth)
	}
	if len(d.Countersignatures) != 1 || d.Countersignatures[0].Statement != "s" || string(d.Countersignatures[0].Signature) != "\x01" {
		t.Fatalf("delivery %+v", d)
	}
}

// TestCountersignaturesNeverReadsAFailureAsNone: every answer but a 200 with
// a strict body is an error, so a caller cannot take a refused, failed,
// truncated or oversized read for "no records". Statuses come back as a
// *StatusError naming the code.
func TestCountersignaturesNeverReadsAFailureAsNone(t *testing.T) {
	gid := strings.Repeat("cd", 32)
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"403 agent bearer":  {http.StatusForbidden, `{"countersignatures":[]}`},
		"404":               {http.StatusNotFound, `{"countersignatures":[]}`},
		"503":               {http.StatusServiceUnavailable, `{"countersignatures":[]}`},
		"500":               {http.StatusInternalServerError, ``},
		"204":               {http.StatusNoContent, ``},
		"200 empty body":    {http.StatusOK, ``},
		"200 truncated":     {http.StatusOK, `{"countersignatures":[{"statement":"s"`},
		"200 null list":     {http.StatusOK, `{"countersignatures":null}`},
		"200 folded key":    {http.StatusOK, `{"Countersignatures":[]}`},
		"200 key twice":     {http.StatusOK, `{"countersignatures":[],"countersignatures":[]}`},
		"200 html":          {http.StatusOK, `<html>ok</html>`},
		"200 over the cap":  {http.StatusOK, `{"countersignatures":[{"statement":"` + strings.Repeat("x", maxDeliveryBytes) + `","signature":"","public_key":""}]}`},
		"200 trailing data": {http.StatusOK, `{"countersignatures":[]}{}`},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		d, err := New(srv.URL).Countersignatures(context.Background(), gid)
		srv.Close()
		if err == nil {
			t.Errorf("%s: read as %+v, want an error", name, d)
			continue
		}
		var se *StatusError
		if tc.status != http.StatusOK && (!errors.As(err, &se) || se.StatusCode != tc.status) {
			t.Errorf("%s: %v is not a StatusError %d", name, err, tc.status)
		}
	}
}

// TestCountersignaturesRefusesAMalformedGitoid: the gitoid is spliced into a
// path, so anything but 64 lowercase hex is refused before a request is made.
func TestCountersignaturesRefusesAMalformedGitoid(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("request sent for %q", r.URL.Path)
	}))
	defer srv.Close()
	for _, gid := range []string{"", "../download/x", strings.Repeat("AB", 32), strings.Repeat("ab", 31), strings.Repeat("ab", 32) + "/x", strings.Repeat("ab", 32) + "?a=b"} {
		if _, err := New(srv.URL).Countersignatures(context.Background(), gid); err == nil {
			t.Errorf("gitoid %q accepted", gid)
		}
	}
}
