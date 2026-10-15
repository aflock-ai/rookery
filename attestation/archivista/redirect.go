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

package archivista

import (
	"fmt"
	"net"
	"net/http"
)

// sameOriginRedirect is a net/http CheckRedirect that refuses any redirect to a
// different origin (scheme+host) than the original request, and any redirect to
// a non-public IP literal (loopback excepted, link-local, private).
//
// Archivista requests carry the platform session token as an Authorization:
// Bearer header (see WithHeaders, used by `cilock run --enable-archivista`,
// `policy push`, `policy from-commit`, and `bundle create`). A bearer-bearing
// client follows 30x by default — a compromised or MITM'd Archivista could 302
// the upload/download to https://attacker.tld or http://169.254.169.254,
// resending the bearer and the uploaded DSSE bundle. This is installed as the
// default CheckRedirect in New() so EVERY caller is covered without having to
// remember. Mirrors cilock/internal/config.SameOriginRedirect (a separate Go
// module, so the policy is duplicated rather than imported).
func sameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	// A custom CheckRedirect replaces net/http's default ten-hop limit.
	if len(via) >= 10 {
		return fmt.Errorf("refusing redirect: stopped after %d redirects", len(via))
	}
	orig := via[0].URL
	if req.URL.User != nil {
		return fmt.Errorf("refusing redirect to %s://%s carrying userinfo", req.URL.Scheme, req.URL.Host)
	}
	if !asciiEqualFold(req.URL.Scheme, orig.Scheme) || !asciiEqualFold(req.URL.Host, orig.Host) {
		return fmt.Errorf("refusing cross-origin redirect from %s://%s to %s://%s (bearer would leak)",
			orig.Scheme, orig.Host, req.URL.Scheme, req.URL.Host)
	}
	if host := req.URL.Hostname(); !isPublicRedirectHost(host) {
		return fmt.Errorf("refusing redirect to non-public host %q", host)
	}
	return nil
}

// isPublicRedirectHost reports whether host is acceptable as a redirect target.
// A hostname (non-IP) is allowed — DNS resolution is the transport's concern and
// the same-origin check already pins it. An IP literal must be a public address:
// link-local (incl. 169.254.169.254 cloud metadata), private, unspecified, and
// multicast ranges are refused. Loopback is permitted only because local
// standalone/dev legitimately serves over 127.0.0.1, and the same-origin guard
// runs first.
func isPublicRedirectHost(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		// Not an IP literal — a hostname. Same-origin already constrains it.
		return true
	}
	if ip.IsLoopback() {
		return true
	}
	return !(ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast())
}

// asciiEqualFold compares up to ASCII case only; a string with a non-ASCII
// byte never matches. strings.EqualFold folds Unicode (the Kelvin sign equals
// k), while the transport maps a non-ASCII host through IDNA to a different
// punycode host, so a Unicode fold would follow a redirect off the origin.
// Mirrors platformauth.SameSchemeHost (a separate Go module).
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if x >= 0x80 || y >= 0x80 {
			return false
		}
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}
