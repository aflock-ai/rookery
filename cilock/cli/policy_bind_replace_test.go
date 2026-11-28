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

package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// `policy bind pushgate` waits by default and can replace a release
// (docs/design/planned/cilock-policy-bind-ux.md, sections A and B). The wait
// logic itself is covered by policy_assignment_change_test.go; these tests
// cover the command around it: flags, the review link, the default, the
// no-login hand-off, and one end-to-end run against a stand-in gate.

const (
	bindNewRelease = "22222222-2222-4222-8222-222222222222"
	bindOldRelease = "11111111-1111-4111-8111-111111111111"
	bindRepo       = "github.com/testifysec/judge"
	bindPlatform   = "https://platform.testifysec.com"
)

func TestBindPushgateRefusesAReplacesThatIsNotAnExactOtherRelease(t *testing.T) {
	stubPushgateDiscovery(t, "https://pushgate.dev", nil)
	opened := stubReviewOpener(t)
	good := bindPushgateOpts{release: bindNewRelease, replaces: bindOldRelease, repo: bindRepo, mode: "warn"}
	cases := map[string]func(o *bindPushgateOpts){
		"latest":          func(o *bindPushgateOpts) { o.replaces = "latest" },
		"tag":             func(o *bindPushgateOpts) { o.replaces = "v1" },
		"upper uuid":      func(o *bindPushgateOpts) { o.replaces = "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE" },
		"uuid plus query": func(o *bindPushgateOpts) { o.replaces = bindOldRelease + "&repo=evil" },
		"itself":          func(o *bindPushgateOpts) { o.replaces = bindNewRelease },
		"with --json":     func(o *bindPushgateOpts) { o.json = true },
	}
	for name, mut := range cases {
		o := good
		mut(&o)
		if err := runBindPushgate(context.Background(), &bytes.Buffer{}, o); err == nil {
			t.Errorf("%s: accepted %+v", name, o)
		}
	}
	if len(*opened) != 0 {
		t.Fatalf("a refused input still opened %v", *opened)
	}
}

func TestBindPushgateReviewLinkNamesTheReleaseItReplaces(t *testing.T) {
	// The hand-off reads the repository first (the swap must be real), so the
	// stand-in gate holds the release being replaced.
	gate := &scriptedGate{rows: []string{gateRow(7, bindOldRelease+"=warn")}}
	srv, _ := gateServer(t, gate.serve)
	stubPushgateDiscovery(t, srv.URL, nil)
	stubSession(t, bindPlatform)
	prev := gateReadClient
	t.Cleanup(func() { gateReadClient = prev })
	gateReadClient = srv.Client()
	opened := stubReviewOpener(t)
	var out bytes.Buffer
	err := runBindPushgate(context.Background(), &out, bindPushgateOpts{release: bindNewRelease, replaces: bindOldRelease,
		repo: bindRepo, mode: "warn", reason: "v2", platformURL: bindPlatform})
	if err != nil {
		t.Fatal(err)
	}
	if len(*opened) != 1 {
		t.Fatalf("opened %v, want exactly the review", *opened)
	}
	u, err := url.Parse((*opened)[0])
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("assign") != bindNewRelease || q.Get("replaces") != bindOldRelease || q.Get("repo") != bindRepo {
		t.Fatalf("review URL = %s", u)
	}
	if !strings.Contains(out.String(), "replaces:   "+bindOldRelease) {
		t.Fatalf("the person is not shown what the change takes off:\n%s", out.String())
	}
	// A link without --replaces is byte for byte what it was.
	if got, want := assignReviewURL("https://pushgate.dev", bindNewRelease, bindRepo), assignReviewURLReplacing("https://pushgate.dev", bindNewRelease, bindRepo, ""); got != want || strings.Contains(got, "replaces") {
		t.Fatalf("assignReviewURL = %s, want %s", got, want)
	}
}

// --json is the machine hand-off and has never waited; typing it must not
// start failing because the wait became the default.
func TestBindPushgateJSONAloneDoesNotWaitAndNeedsNoLogin(t *testing.T) {
	stubPushgateDiscovery(t, "https://pushgate.dev", nil)
	stubReviewOpener(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	out, err := runCmd(t, PolicyBindPushgateCmd(), "--release", bindNewRelease, "--repo", bindRepo, "--json", "--platform-url", bindPlatform)
	if err != nil {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if !strings.Contains(out, `"applied": false`) {
		t.Fatalf("output:\n%s", out)
	}
}

func TestBindPushgateWaitAndJSONTypedTogetherStillRefuse(t *testing.T) {
	stubPushgateDiscovery(t, "https://pushgate.dev", nil)
	opened := stubReviewOpener(t)
	_, err := runCmd(t, PolicyBindPushgateCmd(), "--release", bindNewRelease, "--repo", bindRepo, "--wait", "--json", "--platform-url", bindPlatform)
	if err == nil || !strings.Contains(err.Error(), "--wait does not combine with --json") {
		t.Fatalf("err = %v", err)
	}
	if len(*opened) != 0 {
		t.Fatalf("opened %v", *opened)
	}
}

// The default wait with no login of yours: the review is still handed off
// (an agent's shell has nothing else to do), and the exit is 2 so nothing
// reads the hand-off as an applied change. --wait=false is the exit 0 form.
func TestBindPushgateDefaultWaitWithoutALoginHandsOffAndExits2(t *testing.T) {
	stubPushgateDiscovery(t, "https://pushgate.dev", nil)
	opened := stubReviewOpener(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	out, err := runCmd(t, PolicyBindPushgateCmd(), "--release", bindNewRelease, "--repo", bindRepo, "--platform-url", bindPlatform)
	if code := exitCodeFor(err); code != 2 {
		t.Fatalf("exit %d (%v), want 2\n%s", code, err, out)
	}
	for _, want := range []string{"handed off, not confirmed", "cilock login", "--wait=false"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err lacks %q: %v", want, err)
		}
	}
	if len(*opened) != 1 || !strings.Contains(out, (*opened)[0]) {
		t.Fatalf("the review was not handed off: opened %v\n%s", *opened, out)
	}

	out, err = runCmd(t, PolicyBindPushgateCmd(), "--release", bindNewRelease, "--repo", bindRepo, "--wait=false", "--platform-url", bindPlatform)
	if err != nil {
		t.Fatalf("--wait=false must hand off and exit 0: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Nothing has changed yet") || !strings.Contains(out, "cilock policy assignments --repo "+bindRepo) {
		t.Fatalf("the hand-off does not say how to look later:\n%s", out)
	}
}

// A stand-in Pushgate that serves a scripted sequence of rows and records
// every request it gets.
type scriptedGate struct {
	mu   sync.Mutex
	seen []string
	rows []string
}

func (g *scriptedGate) serve(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	g.seen = append(g.seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization")+" body="+string(body))
	i := len(g.seen) - 1
	if i >= len(g.rows) {
		i = len(g.rows) - 1
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, g.rows[i])
}

func gateRow(generation int, releases ...string) string {
	rs := make([]string, 0, len(releases))
	for _, r := range releases {
		id, mode, _ := strings.Cut(r, "=")
		rs = append(rs, `{"release_id":"`+id+`","definition_id":"d","mode":"`+mode+`"}`)
	}
	return `{"connection_id":"` + bindRepo + `","generation":` + strconv.Itoa(generation) + `,"releases":[` + strings.Join(rs, ",") +
		`],"presets":["signed"],"preset_modes":{"signed":"block"},"read_by":"u","read_at":"2026-11-28T12:00:00Z"}`
}

// The whole bind against a stand-in gate: swap v1 for v2, the review lands
// the add first and the removal after. It exits 0 only at the second row, the
// report names generation, both modes and the removed release, the person's
// login is the only credential sent, and nothing but GET reaches the gate:
// the command never applies anything (the contract's activation actor).
func TestBindPushgateReplaceWaitsForTheRemovalAndNeverWritesToTheGate(t *testing.T) {
	gate := &scriptedGate{rows: []string{
		gateRow(7, bindOldRelease+"=warn"),
		gateRow(7, bindOldRelease+"=warn"),
		gateRow(8, bindOldRelease+"=warn", bindNewRelease+"=warn"),
		gateRow(9, bindNewRelease+"=warn"),
	}}
	srv, _ := gateServer(t, gate.serve)
	stubPushgateDiscovery(t, srv.URL, nil)
	opened := stubReviewOpener(t)
	stubSession(t, bindPlatform)
	prevClient, prevInterval, prevLabels := gateReadClient, assignmentWaitInterval, releaseLabelsFor
	t.Cleanup(func() {
		gateReadClient, assignmentWaitInterval, releaseLabelsFor = prevClient, prevInterval, prevLabels
	})
	gateReadClient, assignmentWaitInterval = srv.Client(), time.Millisecond
	releaseLabelsFor = func(context.Context, *policySession, []string) map[string]gateReleaseLabel {
		return map[string]gateReleaseLabel{bindNewRelease: {Definition: "judge-trivy", Tag: "v2"}, bindOldRelease: {Definition: "judge-trivy", Tag: "v1"}}
	}

	var out bytes.Buffer
	err := runBindPushgate(context.Background(), &out, bindPushgateOpts{release: bindNewRelease, replaces: bindOldRelease, repo: bindRepo,
		mode: "warn", reason: "v2", platformURL: bindPlatform, wait: true, timeout: time.Minute})
	if err != nil {
		t.Fatalf("err = %v\n%s", err, out.String())
	}
	if len(*opened) != 1 {
		t.Fatalf("opened %v, want the review once", *opened)
	}
	for _, want := range []string{"is still on", "recorded in generation 9", "Generation 9 (was 7).", "Removed:", bindOldRelease, "was warn", "judge-trivy v2", "judge-trivy v1"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if len(gate.seen) != 4 {
		t.Fatalf("the gate was asked %d times, want 4: %v", len(gate.seen), gate.seen)
	}
	for _, s := range gate.seen {
		if s != "GET /gh/testifysec/judge.git/assignment Bearer test-session-token body=" {
			t.Errorf("the gate got %q: only a bodiless GET with the person's login may reach it", s)
		}
	}
}

func TestBindPushgateReplaceOfAReleaseThatIsNotOnTheRepositoryOpensNothing(t *testing.T) {
	gate := &scriptedGate{rows: []string{gateRow(3, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee=warn")}}
	srv, _ := gateServer(t, gate.serve)
	stubPushgateDiscovery(t, srv.URL, nil)
	opened := stubReviewOpener(t)
	stubSession(t, bindPlatform)
	prev := gateReadClient
	t.Cleanup(func() { gateReadClient = prev })
	gateReadClient = srv.Client()
	err := runBindPushgate(context.Background(), &bytes.Buffer{}, bindPushgateOpts{release: bindNewRelease, replaces: bindOldRelease, repo: bindRepo,
		mode: "warn", platformURL: bindPlatform, wait: true, timeout: time.Minute})
	if code := exitCodeFor(err); code != 64 || !strings.Contains(err.Error(), "nothing to replace") {
		t.Fatalf("exit %d, %v; want 64", code, err)
	}
	if len(*opened) != 0 {
		t.Fatalf("opened %v for a change with nothing to replace", *opened)
	}
}
