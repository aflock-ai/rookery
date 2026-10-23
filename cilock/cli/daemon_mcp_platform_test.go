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

// jade:ring local

package cli

import (
	"net"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

// countingListener accepts and immediately closes TCP connections on
// loopback, counting them: the observable for "this URL was reached".
func countingListener(t *testing.T) (url string, accepted *int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var n int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			atomic.AddInt64(&n, 1)
			_ = c.Close()
		}
	}()
	return "https://" + ln.Addr().String(), &n
}

// Cole's ruling: a live tool reaches only the platform the daemon was
// installed with. A caller-chosen platform URL is refused with the
// catalogued code before the command runs, so it is never connected to;
// with no URL named, the command reaches the installed platform rather than
// cilock's compiled-in default.
func TestMCPPlatform_CallerURLIsRefusedBeforeAnyNetworkIO(t *testing.T) {
	installed, installedHits := countingListener(t)
	chosen, chosenHits := countingListener(t)
	t.Setenv(installedPlatformEnv, installed)
	for _, tool := range []string{"doctor", "verify", "whoami"} {
		out := callAs(t, "1001", tool, `{"platform-url":"`+chosen+`"}`)
		if out.Refusal == nil || out.Refusal.Code != mcptools.CodePlatformURL {
			t.Errorf("%s with a caller-chosen platform: %+v; want %s", tool, out.Refusal, mcptools.CodePlatformURL)
		}
	}
	if n := atomic.LoadInt64(chosenHits); n != 0 {
		t.Fatalf("the caller-chosen platform was connected to %d times", n)
	}
	out := callAs(t, "1001", "doctor", `{"json":true}`)
	if out.Refusal != nil {
		t.Fatalf("doctor with no platform named: %+v", out.Refusal)
	}
	if atomic.LoadInt64(installedHits) == 0 || atomic.LoadInt64(chosenHits) != 0 {
		t.Errorf("doctor reached installed=%d chosen=%d times; want the installed platform only",
			atomic.LoadInt64(installedHits), atomic.LoadInt64(chosenHits))
	}
}

// An installed URL that is set but not an https origin stops the daemon's
// tools from being built at all, rather than pinning to nothing.
func TestMCPPlatform_InvalidInstalledURLIsAnError(t *testing.T) {
	for _, bad := range []string{"", "http://platform.example.com", "https://platform.example.com/api"} {
		t.Setenv(installedPlatformEnv, bad)
		if _, err := daemonMCPDispatcher(); err == nil {
			t.Errorf("%s=%q built a dispatcher", installedPlatformEnv, bad)
		}
	}
}

// urlFlagName matches a flag whose name says it carries a network location.
var urlFlagName = regexp.MustCompile(`(^|-)(url|urls|uri|uris|server|servers|endpoint|host|issuer)$`)

// notFetched are live flags whose names look like a location but which the
// command only compares against, or which name local PEM files; each was
// read from its definition (internal/options/verify.go:451-516,
// cli/sigstore_verify_bundle.go:84-86).
var notFetched = map[string]string{
	"policy-timestamp-servers":                   "paths to TSA certificate files",
	"slsa-public-sigstore-timestamp-servers":     "paths to PEM files",
	"policy-uris":                                "x.509 SAN values the signer must carry",
	"policy-fulcio-oidc-issuer":                  "a Fulcio certificate extension value matched, never fetched",
	"policy-fulcio-run-invocation-uri":           "a Fulcio certificate extension value matched, never fetched",
	"policy-fulcio-source-repository-uri":        "a Fulcio certificate extension value matched, never fetched",
	"policy-fulcio-build-config-uri":             "a Fulcio certificate extension value matched, never fetched",
	"certificate-oidc-issuer":                    "an expected certificate issuer, matched",
	"platform-signer-issuer":                     "the pinned platform signer's Fulcio issuer, compared byte for byte, never fetched",
	"policy-fulcio-source-repository-identifier": "a Fulcio certificate extension value matched, never fetched",
}

// liveURLFlagProblems names every live argument whose name says it carries
// a URL or server but which is neither pinned to the installed platform nor
// reviewed as never fetched, and every reviewed entry no live tool takes.
func liveURLFlagProblems(table map[string]mcptools.Entry) []string {
	pinned := map[string]bool{}
	for _, f := range mcptools.PinnedFlags {
		pinned[f] = true
	}
	var bad []string
	used := map[string]bool{}
	for path, e := range table {
		if e.Class != mcptools.Live {
			continue
		}
		for _, a := range e.Allow {
			if _, ok := notFetched[a]; ok {
				used[a] = true
			}
			if pinned[a] || !urlFlagName.MatchString(a) {
				continue
			}
			if _, ok := notFetched[a]; !ok {
				bad = append(bad, path+" --"+a+": names a network location and is neither pinned nor reviewed")
			}
		}
	}
	for a := range notFetched {
		if !used[a] {
			bad = append(bad, "--"+a+": reviewed as never fetched, but no live tool takes it")
		}
	}
	sort.Strings(bad)
	return bad
}

// The gate for the next flag: every argument a live tool accepts whose name
// says it carries a URL or server is pinned or reviewed as never fetched.
func TestMCPPlatform_EveryLiveURLFlagIsPinnedOrReviewed(t *testing.T) {
	table := classes(t)
	if bad := liveURLFlagProblems(table); len(bad) > 0 {
		t.Errorf("live URL flags:\n  %s", strings.Join(bad, "\n  "))
	}
	// Not vacuous: a new live server flag that is neither pinned nor
	// reviewed is reported.
	e := table["verify"]
	e.Allow = append(append([]string(nil), e.Allow...), "rekor-server")
	table["verify"] = e
	if bad := liveURLFlagProblems(table); len(bad) != 1 || !strings.Contains(bad[0], "--rekor-server") {
		t.Errorf("an unreviewed live server flag was not reported: %v", bad)
	}
}
