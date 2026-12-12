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
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// recordingFiles serves dir as a GOPROXY over http and records every
// request path, so a test sees what a fill asked the proxy for while the
// public module it needs is really there.
func recordingFiles(t *testing.T, dir string) (url string, asked func() []string) {
	t.Helper()
	var mu sync.Mutex
	var paths []string
	files := http.FileServer(http.Dir(dir))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		files.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string{}, paths...)
	}
}

// privateAsk reports a request path that names a module under one of the
// test's private prefixes, in any spelling go's proxy protocol uses.
func privateAsk(paths []string) string {
	for _, p := range paths {
		if strings.Contains(p, "corp.example") || strings.Contains(p, "!corp") || strings.Contains(p, "Corp") {
			return p
		}
	}
	return ""
}

// A module that does not vendor and requires private modules never sends
// their paths to the proxy once the node names its private prefixes: the
// recording proxy sees the public dependency (the fill still forwards) and
// nothing under a private prefix, in either a plain or a case-escaped
// spelling, and go never fetches them directly (C6H-D19).
func TestModCacheNeverAsksTheProxyForAPrivatePath(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy, asked := recordingFiles(t, strings.TrimPrefix(fileProxy(t), "file://"))
	repo, sha := commitApp(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire (\n\tcorp.example/private v1.0.0\n\texample.com/dep v1.0.0\n\tgithub.com/Corp/secret v1.2.3\n)\n",
		"app.go": "package app\n\nimport (\n\t_ \"corp.example/private\"\n\t_ \"example.com/dep\"\n\t_ \"github.com/Corp/secret\"\n)\n",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
	m.Private = func(context.Context) (string, error) { return "corp.example,github.com/Corp", nil }
	if _, _, err := m.Fill(context.Background(), sha); err != nil {
		t.Fatal(err)
	}
	if p := privateAsk(asked()); p != "" {
		t.Fatalf("the fill asked the proxy for %s: %q", p, asked())
	}
	public := false
	for _, p := range asked() {
		public = public || strings.HasPrefix(p, "/example.com/dep/@v/")
	}
	if !public {
		t.Fatalf("the fill forwarded nothing, so the test proves nothing: %q", asked())
	}
}

// The filter carries the proxy's answers back, not only the requests: with
// private prefixes set, a commit needing only a public module gets a
// verified cache holding it.
func TestModCacheFillsAPublicModuleThroughThePrivateFilter(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("no zip")
	}
	proxy, _ := recordingFiles(t, strings.TrimPrefix(fileProxy(t), "file://"))
	repo, sha := tidyApp(t, goBin, proxy, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"app.go": "package app\n\nimport _ \"example.com/dep\"\n",
	})
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
	m.Private = func(context.Context) (string, error) { return "corp.example", nil }
	visible, failed, err := m.Fill(context.Background(), sha)
	if err != nil || visible == "" || len(failed) > 0 {
		t.Fatalf("cache %q, notes %q, %v: want a verified cache", visible, failed, err)
	}
	if _, err := os.Stat(filepath.Join(visible, "example.com", "dep@v1.0.0", "dep.go")); err != nil {
		t.Fatalf("the cache lacks the public module: %v", err)
	}
}

// Prefixes the node cannot read or parse are not "no prefixes": the fill
// fetches nothing at all and says why, so an outage never sends a private
// path to the proxy.
func TestModCacheFetchesNothingWithoutReadablePrivatePrefixes(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	for name, private := range map[string]func(context.Context) (string, error){
		"unreadable":  func(context.Context) (string, error) { return "", errors.New("imds: 503") },
		"bad pattern": func(context.Context) (string, error) { return "corp.example,[", nil },
	} {
		t.Run(name, func(t *testing.T) {
			proxy, asked := recordingProxy(t)
			repo, sha := commitApp(t, map[string]string{
				"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire corp.example/private v1.0.0\n",
				"app.go": "package app\n\nimport _ \"corp.example/private\"\n",
			})
			cache := filepath.Join(t.TempDir(), "modcache")
			t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
			m, _ := fillFor(t, repo, cache, goBin, proxy, "off")
			m.Private = private
			got, failed, err := m.Fill(context.Background(), sha)
			if err != nil {
				t.Fatal(err)
			}
			if got != "" || len(failed) == 0 || !strings.Contains(strings.Join(failed, "; "), "private") {
				t.Fatalf("cache %q, notes %q: want no cache and a note naming the private prefixes", got, failed)
			}
			if len(asked()) != 0 {
				t.Fatalf("the fill asked the proxy %q", asked())
			}
		})
	}
}

// The filter in front of the proxy refuses every request naming a private
// module, in every shape go's proxy and checksum-database protocols use,
// and anything it cannot parse; it forwards the rest unchanged.
func TestPrivateFilterRefusesEveryPrivateRequest(t *testing.T) {
	upstream, asked := recordingProxy(t)
	pats, err := privatePatterns("corp.example,github.com/Corp,*.internal.example")
	if err != nil {
		t.Fatal(err)
	}
	f, err := newPrivateFilter(upstream, pats)
	if err != nil {
		t.Fatal(err)
	}
	refused := []string{
		"/corp.example/@v/list",
		"/corp.example/x/@v/v1.0.0.info",
		"/corp.example/x/@v/v1.0.0.mod",
		"/corp.example/x/@v/v1.0.0.zip",
		"/corp.example/x/@latest",
		"/corp.example/x/v2/@v/list",
		"/github.com/!corp/secret/@v/v1.0.0.mod",
		"/github.com/!corp/@v/list",
		"/a.internal.example/m/@v/list",
		"/sumdb/sum.golang.org/lookup/corp.example/x@v1.0.0",
		"/sumdb/sum.golang.org/lookup/github.com/!corp/x@v1.0.0",
		"/corp%2eexample/x/@v/list",                       // percent-encoded
		"/example.com/x/@v/../../../corp.example/@v/list", // climbs out
		"/example.com/x/@v/v1.0.0.info/../../../../corp.example/@v/list",
		"/example.com//x/@v/list", // not clean
		"/github.com/!!x/@v/list", // not an escaped path
		"/corp.example",           // no proxy endpoint
		"/",
		"/sumdb/sum.golang.org/lookup/",
		"/sumdb/sum.golang.org/lookup/github.com/!!x@v1.0.0",
		"/sumdb/sum.golang.org/corp.example/x@v1.0.0", // an operation the filter does not know
		"/sumdb/sum.golang.org/tile/8/0/corp.example",
		"/sumdb/sum.golang.org",
	}
	for _, p := range refused {
		w := httptest.NewRecorder()
		f.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://filter"+p, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("%s answered %d, want 404", p, w.Code)
		}
	}
	if len(asked()) != 0 {
		t.Fatalf("refused requests reached the proxy: %q", asked())
	}
	w := httptest.NewRecorder()
	f.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "http://filter/example.com/dep/@v/list", nil))
	if w.Code == http.StatusOK || len(asked()) != 0 {
		t.Fatalf("a POST answered %d and reached %q", w.Code, asked())
	}
	forwarded := []string{
		"/example.com/dep/@v/list",
		"/example.com/dep/@latest",
		"/corp.example.com/x/@v/list", // another host, not under corp.example
		"/notcorp.example/x/@v/list",
		"/github.com/corp/x/@v/list", // module paths are case-sensitive, as GOPRIVATE's are
		"/golang.org/toolchain/@v/v0.0.1-go1.27.5.linux-amd64.zip",
		"/sumdb/sum.golang.org/supported",
		"/sumdb/sum.golang.org/latest",
		"/sumdb/sum.golang.org/tile/8/0/000",
		"/sumdb/sum.golang.org/tile/8/data/x123/456.p/10",
		"/sumdb/sum.golang.org/lookup/example.com/dep@v1.0.0",
	}
	for _, p := range forwarded {
		f.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://filter"+p, nil))
	}
	got := asked()
	if strings.Join(got, "\n") != strings.Join(forwarded, "\n") {
		t.Fatalf("forwarded %q, want %q", got, forwarded)
	}
}

// GOPRIVATE syntax, as go reads it, and refused when go would silently
// match nothing.
func TestPrivatePatterns(t *testing.T) {
	for in, want := range map[string]string{
		"":                          "",
		"corp.example":              "corp.example",
		" corp.example , a.b/c ,":   "corp.example,a.b/c",
		"corp.example a.b/c":        "corp.example,a.b/c",
		"corp.example\r\na.b/c\r\n": "corp.example,a.b/c",
		"corp.example\u00a0\va.b/c": "corp.example,a.b/c",
		"*.internal.example,a.b":    "*.internal.example,a.b",
	} {
		got, err := privatePatterns(in)
		if err != nil || got != want {
			t.Errorf("privatePatterns(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"[", "corp.example,a[", "a\\"} {
		if _, err := privatePatterns(bad); err == nil {
			t.Errorf("privatePatterns(%q) accepted", bad)
		}
	}
}

// With private prefixes the download still has no direct fallback and no
// GONOPROXY or GOPRIVATE (either would make go contact the private path's
// host itself, a go-get lookup before GOVCS refuses); it skips the checksum
// database for exactly those prefixes.
func TestModCachePrivateEnvironmentHasNoDirectPath(t *testing.T) {
	env := fillEnv("/h", "/c", "http://127.0.0.1:1", DefaultSumDB, "corp.example,github.com/Corp")
	found := false
	for _, kv := range env {
		found = found || kv == "GONOSUMDB=corp.example,github.com/Corp"
		if strings.Contains(kv, "direct") || strings.HasPrefix(kv, "GOPRIVATE=") || strings.HasPrefix(kv, "GONOPROXY=") ||
			strings.HasPrefix(kv, "GOINSECURE=") || (strings.HasPrefix(kv, "GOVCS=") && kv != "GOVCS=*:off") {
			t.Errorf("the download environment carries %s", kv)
		}
	}
	if !found {
		t.Errorf("the download environment lacks GONOSUMDB: %q", env)
	}
}
