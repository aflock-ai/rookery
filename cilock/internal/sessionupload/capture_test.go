// jade:ring local

package sessionupload

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGetCaptureReadsOnlyAnAnswer(t *testing.T) {
	for name, c := range map[string]struct {
		status   int
		body     string
		on       bool
		revision int64 // -1: none
		fails    bool
	}{
		"on":                {200, `{"capture":"on","mode":"observe","revision":7}`, true, 7, false},
		"off":               {200, `{"capture":"off","mode":"off","revision":0}`, false, 0, false},
		"on, no revision":   {200, `{"capture":"on","mode":"observe"}`, true, -1, false},
		"negative revision": {200, `{"capture":"on","revision":-1}`, false, -1, true},
		"neither":           {200, `{"capture":"maybe"}`, false, -1, true},
		"no field":          {200, `{"mode":"block"}`, false, -1, true},
		"not json":          {200, `on`, false, -1, true},
		"trailing garbage":  {200, `{"capture":"on","revision":7} {"capture":"off"}`, false, -1, true},
		"over 4 KiB":        {200, `{"capture":"on","revision":7,"pad":"` + strings.Repeat("x", 4096) + `"}`, false, -1, true},
		"no door":           {404, ``, false, -1, true},
		"not this agent's":  {403, `{"capture":"on"}`, false, -1, true},
		"down":              {503, `{"capture":"on"}`, false, -1, true},
	} {
		var gotRepo, gotAuth string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/api/agent-sessions/capture" {
				http.NotFound(w, r)
				return
			}
			gotRepo, gotAuth = r.URL.Query().Get("repository"), r.Header.Get("Authorization")
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		}))
		got, err := GetCapture(context.Background(), srv.Client(), srv.URL, "tok", "github.com/acme/app")
		srv.Close()
		rev := int64(-1)
		if got.Revision != nil {
			rev = *got.Revision
		}
		if got.On != c.on || rev != c.revision || (err != nil) != c.fails {
			t.Errorf("%s: %+v (revision %d), %v", name, got, rev, err)
		}
		if gotRepo != "github.com/acme/app" || gotAuth != "Bearer tok" {
			t.Errorf("%s: repository %q, authorization %q", name, gotRepo, gotAuth)
		}
	}
}

func TestCaptureCacheKeepsAnAnswerFiveMinutes(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	c := CaptureCache{Path: filepath.Join(t.TempDir(), "capture.json"), Now: func() time.Time { return now }}
	if _, ok := c.Lookup("p r"); ok {
		t.Fatal("an empty cache answered")
	}
	rev := int64(3)
	if err := c.Remember("p r", Capture{Revision: &rev}); err != nil {
		t.Fatal(err)
	}
	if got, ok := c.Lookup("p r"); !ok || got.On || got.Revision == nil || *got.Revision != 3 {
		t.Fatalf("got %+v, %v; want off at revision 3 from the cache", got, ok)
	}
	if _, ok := c.Lookup("p other"); ok {
		t.Fatal("another repository's answer was used")
	}
	now = now.Add(CaptureTTL - time.Second)
	if _, ok := c.Lookup("p r"); !ok {
		t.Fatal("an answer inside five minutes was not used")
	}
	now = now.Add(time.Second)
	if _, ok := c.Lookup("p r"); ok {
		t.Fatal("an answer five minutes old was used")
	}
	now = now.Add(-time.Hour)
	if _, ok := c.Lookup("p r"); ok {
		t.Fatal("an answer stamped in the future was used")
	}
}

func TestGetCaptureWithNoRepositorySendsNoQuery(t *testing.T) {
	var rawQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{"capture":"on","revision":1}`))
	}))
	defer srv.Close()
	if _, err := GetCapture(context.Background(), srv.Client(), srv.URL, "tok", ""); err != nil || rawQuery != "" {
		t.Fatalf("query %q, %v", rawQuery, err)
	}
}
