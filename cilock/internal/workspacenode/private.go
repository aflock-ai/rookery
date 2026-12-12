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
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"

	"golang.org/x/mod/module"
)

// Private module prefixes (pushgate-compute/c6h.md C6H-D19). A module path
// they match never leaves the node: go's own GOPRIVATE cannot do that,
// since a path it matches is fetched direct, and go resolves a direct path's
// host (an HTTPS go-get lookup) before GOVCS refuses it. So the fill keeps
// the proxy as go's only source and puts a filter in front of it, on
// loopback, that answers 404 for every request naming a private module and
// forwards the rest; go then fails that module visibly, and GONOSUMDB keeps
// it out of the checksum database's lookups.

// privatePatterns is s, GOPRIVATE syntax (comma- or space-separated path
// globs, each matching a path prefix), cleaned to go's comma form. A
// pattern go's matcher would read as matching nothing is refused: go drops
// path.Match's error, so a typo would send the paths it meant to the proxy.
func privatePatterns(s string) (string, error) {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		if _, err := path.Match(p, p); err != nil {
			return "", fmt.Errorf("pattern %q: %w", p, err)
		}
		out = append(out, p)
	}
	return strings.Join(out, ","), nil
}

// privateFilter is the proxy go reaches while private patterns are set.
type privateFilter struct {
	patterns string
	next     *httputil.ReverseProxy
}

func newPrivateFilter(upstream, patterns string) (*privateFilter, error) {
	u, err := url.Parse(upstream)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("the proxy %q is not an http(s) URL the private filter can forward to", upstream)
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("the default transport is a %T, not an *http.Transport", http.DefaultTransport)
	}
	tr := base.Clone()
	tr.Proxy = nil // as go's own fetch in the fill's environment, which names no HTTP proxy
	return &privateFilter{patterns: patterns, next: &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(u)
			r.Out.URL.RawPath = "" // exactly the path the filter checked
		},
	}}, nil
}

func (f *privateFilter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !f.forwards(r.URL.Path) {
		http.NotFound(w, r)
		return
	}
	f.next.ServeHTTP(w, r)
}

// forwards reports whether p, a request path, may leave the node: one of
// the proxy protocol's module endpoints (<module>/@v/<file>, <module>/@latest)
// or a checksum database request (sumdb/<name>/...; a lookup names its
// module), whose module the patterns do not match. A path that is not
// clean, or whose module does not unescape, is refused: what the filter
// cannot read is never forwarded.
func (f *privateFilter) forwards(p string) bool {
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return false
	}
	p = p[1:]
	if rest, ok := strings.CutPrefix(p, "sumdb/"); ok {
		_, op, ok := strings.Cut(rest, "/")
		if !ok {
			return false
		}
		lookup, ok := strings.CutPrefix(op, "lookup/")
		if !ok {
			// The operations that name no module; anything else could.
			return op == "supported" || op == "latest" || sumdbTile.MatchString(op)
		}
		at := strings.LastIndex(lookup, "@")
		return at > 0 && f.public(lookup[:at])
	}
	if mod, file, ok := strings.Cut(p, "/@v/"); ok {
		return file != "" && !strings.Contains(file, "/") && f.public(mod)
	}
	if mod, ok := strings.CutSuffix(p, "/@latest"); ok {
		return f.public(mod)
	}
	return false
}

// sumdbTile is a checksum database tile path (golang.org/x/mod/sumdb/tlog
// Tile.Path): tile/<height>/<level or data>/[xNNN/...]NNN[.p/<width>].
var sumdbTile = regexp.MustCompile(`^tile/[0-9]+/(data|[0-9]+)(/x[0-9]{3})*/[0-9]{3}(\.p/[0-9]+)?$`)

// public reports whether escaped names a module the patterns do not match.
func (f *privateFilter) public(escaped string) bool {
	mod, err := module.UnescapePath(escaped)
	return err == nil && !module.MatchPrefixPatterns(f.patterns, mod)
}

// startPrivateFilter serves the filter in front of upstream on loopback
// and returns its URL, for GOPROXY, and the stop that ends it.
func startPrivateFilter(upstream, patterns string) (string, func(), error) {
	f, err := newPrivateFilter(upstream, patterns)
	if err != nil {
		return "", nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	srv := &http.Server{Handler: f, ReadHeaderTimeout: 30 * time.Second}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ln) }()
	return "http://" + ln.Addr().String(), func() { _ = srv.Close(); <-done }, nil
}
