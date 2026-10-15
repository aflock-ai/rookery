// jade:ring local

package archivista

import (
	"net/http"
	"net/url"
	"testing"
)

// TestRedirectStaysOnOrigin mirrors cilock's config.SameOriginRedirect value
// space (#12618): port, scheme, userinfo and hop count are all part of the
// decision, not just the host name.
func TestRedirectStaysOnOrigin(t *testing.T) {
	orig := &http.Request{URL: &url.URL{Scheme: "https", Host: "archivista.example:8443"}}
	for _, tc := range []struct {
		name  string
		to    *url.URL
		allow bool
	}{
		{"same origin", &url.URL{Scheme: "https", Host: "archivista.example:8443", Path: "/x"}, true},
		{"other port", &url.URL{Scheme: "https", Host: "archivista.example:443"}, false},
		{"default port elided", &url.URL{Scheme: "https", Host: "archivista.example"}, false},
		{"empty host", &url.URL{Scheme: "https", Host: ":443"}, false},
		{"downgrade", &url.URL{Scheme: "http", Host: "archivista.example:8443"}, false},
		{"userinfo", &url.URL{Scheme: "https", Host: "archivista.example:8443", User: url.UserPassword("u", "p")}, false},
	} {
		err := sameOriginRedirect(&http.Request{URL: tc.to}, []*http.Request{orig})
		if tc.allow && err != nil {
			t.Errorf("%s: refused a same-origin redirect: %v", tc.name, err)
		}
		if !tc.allow && err == nil {
			t.Errorf("%s: followed a redirect to %s", tc.name, tc.to)
		}
	}

	// A custom CheckRedirect replaces net/http's ten-hop limit; a same-origin
	// loop must still stop.
	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = orig
	}
	next := &http.Request{URL: &url.URL{Scheme: "https", Host: "archivista.example:8443"}}
	if err := sameOriginRedirect(next, via); err == nil {
		t.Error("followed an eleventh same-origin redirect")
	}
}
