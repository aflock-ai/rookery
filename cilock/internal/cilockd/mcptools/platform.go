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

package mcptools

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/config"
)

// PlatformURLFlag is the flag through which a live tool reaches a platform.
// Under cilockd it always carries the platform the daemon was installed
// with: a caller may repeat that URL, never name another, because every
// fetch a live tool makes leaves from the daemon's network position.
const PlatformURLFlag = "platform-url"

// ArchivistaServerFlag is pinned with it: a live tool's Archivista is the
// installed platform's own, the one cilock derives (config.Derive). Pinning
// it on every call also covers a command that clears its platform URL, such
// as verify --offline, before deriving Archivista from it.
const ArchivistaServerFlag = "archivista-server"

// PinnedFlags are the flags whose value under cilockd is always the
// installed platform's, never the caller's.
var PinnedFlags = []string{PlatformURLFlag, ArchivistaServerFlag}

// CanonicalPlatformURL returns raw as an https origin, "https://host[:port]",
// lower-cased and without the default port, or an error for anything that
// is not exactly an origin: another scheme, user info, a path, a query, a
// fragment, surrounding space. The comparison is between canonical forms,
// so two spellings of one origin are equal and nothing else is.
func CanonicalPlatformURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%q is not a URL: %w", raw, err)
	}
	if !isOriginShaped(u, raw) {
		return "", fmt.Errorf("%q is not an https platform origin", raw)
	}
	host, err := canonicalHost(u)
	if err != nil {
		return "", fmt.Errorf("%q: %w", raw, err)
	}
	return "https://" + host, nil
}

// isOriginShaped reports whether u is an https URL with a host and nothing
// an origin does not carry.
func isOriginShaped(u *url.URL, raw string) bool {
	return strings.EqualFold(u.Scheme, "https") && u.Opaque == "" && u.User == nil && u.Host != "" &&
		(u.Path == "" || u.Path == "/") && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" &&
		strings.TrimSpace(raw) == raw && !strings.ContainsAny(raw, "#\\")
}

// canonicalHost is u's host lower-cased, bracketed when IPv6, with its port
// unless it is 443; an empty or out-of-range port is an error.
func canonicalHost(u *url.URL) (string, error) {
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("no host")
	}
	// ASCII only (an IDN arrives as punycode), and no IPv6 zone: case
	// folding a non-ASCII host can map a different name onto this one, and
	// a zone does not survive being written back into a URL.
	for _, r := range host {
		if r > 0x7e || r <= 0x20 || r == '%' {
			return "", fmt.Errorf("host %q is not a plain ASCII name or address", host)
		}
	}
	host = strings.ToLower(host)
	p := u.Port()
	if p == "" {
		if strings.HasSuffix(u.Host, ":") {
			return "", fmt.Errorf("empty port")
		}
		p = "443"
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("port %q", p)
	}
	if p == "443" {
		if strings.Contains(host, ":") {
			return "[" + host + "]", nil
		}
		return host, nil
	}
	return net.JoinHostPort(host, p), nil
}

// WithInstalledPlatform pins every live tool that takes PlatformURLFlag to
// raw, the platform the daemon was installed with. An installed value that
// is not an https origin is an error, so a misconfigured daemon refuses to
// serve rather than pin to something it cannot compare against.
func (d *Dispatcher) WithInstalledPlatform(raw string) (*Dispatcher, error) {
	c, err := CanonicalPlatformURL(raw)
	if err != nil {
		return nil, fmt.Errorf("cilockd installed platform: %w", err)
	}
	d.platform = c
	return d, nil
}

// defaultInstalledPlatform is cilock's compiled-in platform, canonical; the
// pin when the operator configured none. It never fails for a sound build.
func defaultInstalledPlatform() string {
	c, err := CanonicalPlatformURL(config.DefaultPlatformURL)
	if err != nil {
		return ""
	}
	return c
}

// pinPlatform refuses a caller platform or Archivista URL other than the
// installed platform's and otherwise sets every pinned flag the tool takes
// to the installed value, so the command never falls back to its own
// default. It runs before the command, so a refused URL is never fetched.
func (d *Dispatcher) pinPlatform(t *Tool, in map[string]json.RawMessage) *Refusal {
	for _, name := range PinnedFlags {
		if _, takes := t.flags[name]; !takes {
			continue
		}
		if d.platform == "" {
			return refuse(CodePlatformURL, "the daemon has no installed platform URL to compare against, so it reaches none")
		}
		want, same := d.pinned(name)
		if v, ok := in[name]; ok {
			var s string
			if jsonKind(v) != kindString || json.Unmarshal(v, &s) != nil || !same(s) {
				return refuse(CodePlatformURL, fmt.Sprintf("`cilock %s --%s` reaches only the installed platform's %s; the call named %s",
					t.Path, name, want, string(v)))
			}
		}
		b, err := json.Marshal(want)
		if err != nil {
			return refuse(CodePlatformURL, err.Error())
		}
		in[name] = b
	}
	return nil
}

// pinned is the installed value of a pinned flag and the test a caller's
// value must pass to be accepted as naming it.
func (d *Dispatcher) pinned(name string) (string, func(string) bool) {
	if name == ArchivistaServerFlag {
		want := config.Derive(d.platform).Archivista
		return want, func(s string) bool { return s == want || s == want+"/" }
	}
	return d.platform, func(s string) bool {
		c, err := CanonicalPlatformURL(s)
		return err == nil && c == d.platform
	}
}

// LookupDaemonEnv reads the daemon's own environment. It holds the sandbox
// lock, so it never runs while a live call has replaced the process
// environment with the call's own (enterSandbox); read there, an operator
// setting would look unset. It must not be called from inside a live call.
func LookupDaemonEnv(key string) (string, bool) {
	sandboxMu.Lock()
	defer sandboxMu.Unlock()
	return os.LookupEnv(key)
}
