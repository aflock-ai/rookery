// jade:ring local

package archivista

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestUserAgentIsToolVersionAndSubcommandOnly(t *testing.T) {
	cases := []struct {
		name, tool, version, sub, want string
	}{
		{"cilock verify", "cilock", "v1.2.3", "verify", "cilock/v1.2.3 (verify)"},
		{"jade nested", "jade", "84c9f47754ab", "land run", "jade/84c9f47754ab (land run)"},
		{"no subcommand", "cilock", "v1.2.3", "", "cilock/v1.2.3"},
		{"no version", "jade", "", "prod evidence", "jade/dev (prod evidence)"},
		// What a caller passes is never trusted to be a bare command path: header
		// injection, flags, paths and tokens are dropped, not escaped.
		{"injection in version", "cilock", "v1\r\nX-Evil: 1", "verify", "cilock/v1X-Evil1 (verify)"},
		{"flags, values and paths dropped", "jade", "abc", "land run --token=s3cr3t /home/me/x ghp_x", "jade/abc (land run)"},
		{"tool sanitized", "ci lock", "v1", "verify", "cilock/v1 (verify)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := UserAgent(c.tool, c.version, c.sub)
			if got != c.want {
				t.Fatalf("UserAgent(%q,%q,%q) = %q, want %q", c.tool, c.version, c.sub, got, c.want)
			}
			if strings.ContainsAny(got, "\r\n=") {
				t.Fatalf("UserAgent %q carries a forbidden byte", got)
			}
		})
	}
}

func TestUserAgentIsBounded(t *testing.T) {
	long := strings.Repeat("a", 500)
	if got := UserAgent(long, long, long+" "+long); len(got) > 200 {
		t.Fatalf("UserAgent length %d, want <= 200", len(got))
	}
}

// uaRecorder answers every Archivista route the client calls and records the
// User-Agent each request carried.
func uaRecorder(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("User-Agent"))
		mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/download/"):
			_, _ = w.Write([]byte(`{"payload":"","payloadType":"x","signatures":[]}`))
		case r.URL.Path == "/query":
			_, _ = w.Write([]byte(`{"data":{"dsses":{"edges":[]}}}`))
		default:
			_, _ = w.Write([]byte(`{"gitoid":"g"}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), seen...) }
}

func setProcessUserAgentForTest(t *testing.T, ua string) {
	t.Helper()
	prev := ProcessUserAgent()
	SetProcessUserAgent(ua)
	t.Cleanup(func() { SetProcessUserAgent(prev) })
}

func TestClientSendsTheProcessUserAgentOnEveryRequest(t *testing.T) {
	setProcessUserAgentForTest(t, "cilock/v9 (verify)")
	srv, seen := uaRecorder(t)
	c := New(srv.URL)
	ctx := context.Background()
	_, _ = c.DownloadRaw(ctx, "abc")
	_, _ = c.SearchGitoids(ctx, SearchGitoidVariables{SubjectDigests: []string{"d"}})
	got := seen()
	if len(got) < 2 {
		t.Fatalf("server saw %d requests, want >= 2", len(got))
	}
	for i, ua := range got {
		if ua != "cilock/v9 (verify)" {
			t.Fatalf("request %d User-Agent = %q, want the process default", i, ua)
		}
	}
}

func TestExplicitUserAgentHeaderWins(t *testing.T) {
	setProcessUserAgentForTest(t, "cilock/v9 (verify)")
	srv, seen := uaRecorder(t)
	c := New(srv.URL, WithHeaders(http.Header{"User-Agent": {"caller/1"}}))
	_, _ = c.DownloadRaw(context.Background(), "abc")
	if got := seen(); len(got) != 1 || got[0] != "caller/1" {
		t.Fatalf("User-Agent = %v, want the caller's own header", got)
	}
}
