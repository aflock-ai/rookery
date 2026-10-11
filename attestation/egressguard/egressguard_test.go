// jade:ring local

package egressguard

import (
	"net/http"
	"net/url"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGuardRefusesAndNamesAnExternalHost: a request the guard is asked to
// proxy for a non-loopback host, plain or CONNECT, is refused and named; one
// for a loopback target is refused but not named.
//
// The client is pointed at the guard with http.ProxyURL, not
// http.ProxyFromEnvironment: the standard library reads the proxy environment
// once per process, so under -count=2 a second run would still be sent to the
// first run's closed listener and record nothing.
func TestGuardRefusesAndNamesAnExternalHost(t *testing.T) {
	g, err := start()
	require.NoError(t, err)
	defer func() { _ = g.ln.Close() }()
	guardURL, err := url.Parse("http://" + g.ln.Addr().String())
	require.NoError(t, err)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(guardURL)}}

	resp, err := client.Get("http://platform.example.test/api/v1/timestamp")
	require.NoError(t, err, "a plain request is answered by the guard itself")
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)

	resp, err = client.Get("https://tsa.example.test/api/v1/timestamp")
	if err == nil {
		_ = resp.Body.Close()
	}
	assert.Error(t, err, "a CONNECT through the refusing proxy must fail")

	resp, err = client.Get("http://127.0.0.1:9/")
	require.NoError(t, err)
	_ = resp.Body.Close()

	report := g.report()
	assert.Contains(t, report, "platform.example.test")
	assert.Contains(t, report, "tsa.example.test:443")
	assert.NotContains(t, report, "127.0.0.1", "a loopback target is not egress")
}

// TestInstallPointsTheProxyEnvironmentAtTheGuard: after install, every proxy
// variable a client or child process reads names the guard, and NO_PROXY
// exempts nothing beyond loopback.
func TestInstallPointsTheProxyEnvironmentAtTheGuard(t *testing.T) {
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "unrelated.example:3128") // restored after the test
	}
	g, err := start()
	require.NoError(t, err)
	defer func() { _ = g.ln.Close() }()
	g.install()

	want := "http://" + g.ln.Addr().String()
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		assert.Equal(t, want, os.Getenv(k), k)
	}
	for _, k := range []string{"NO_PROXY", "no_proxy"} {
		assert.Equal(t, loopbackNoProxy, os.Getenv(k), k)
	}
}
