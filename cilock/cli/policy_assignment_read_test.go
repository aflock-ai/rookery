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
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The gate's assignment read and `policy bind pushgate --wait`
// (docs/design/planned/pushgate-cli-assignment-readback.md §3).

const (
	waitRelease = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	otherRel    = "11111111-1111-4111-8111-111111111111"
)

func assignmentWith(gen int64, rels ...gateRelease) *gateAssignment {
	return &gateAssignment{ConnectionID: "github.com/testifysec/judge", Generation: gen, Releases: rels}
}

func rel(id, mode string) gateRelease {
	return gateRelease{ReleaseID: id, DefinitionID: "d", Mode: mode}
}

// script answers reads in order; the last answer repeats.
type script struct {
	answers []func() (*gateAssignment, error)
	reads   int
}

func (s *script) read(context.Context) (*gateAssignment, error) {
	i := s.reads
	if i >= len(s.answers) {
		i = len(s.answers) - 1
	}
	s.reads++
	return s.answers[i]()
}

func ok(a *gateAssignment) func() (*gateAssignment, error) {
	return func() (*gateAssignment, error) { return a, nil }
}

func fails(err error) func() (*gateAssignment, error) {
	return func() (*gateAssignment, error) { return nil, err }
}

func runWait(t *testing.T, s *script, timeout time.Duration) (string, int, error) {
	t.Helper()
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	opened := 0
	var out bytes.Buffer
	err := waitForAssignment(context.Background(), &out, waitRelease, "block", assignmentWait{
		read:     s.read,
		open:     func() { opened++ },
		interval: 5 * time.Second,
		timeout:  timeout,
		now:      func() time.Time { return now },
		sleep:    func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil },
	})
	return out.String(), opened, err
}

func TestWaitExitsAtOnceOpeningNothingWhenTheStateAlreadyHolds(t *testing.T) {
	s := &script{answers: []func() (*gateAssignment, error){ok(assignmentWith(7, rel(waitRelease, "block")))}}
	out, opened, err := runWait(t, s, time.Minute)
	if err != nil {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if opened != 0 || s.reads != 1 {
		t.Fatalf("opened %d, read %d times; want 0 and 1", opened, s.reads)
	}
	if !strings.Contains(out, "Already assigned") || !strings.Contains(out, "generation 7") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestWaitExitsWhenALaterReadShowsTheStateThroughAnUnrelatedGeneration(t *testing.T) {
	s := &script{answers: []func() (*gateAssignment, error){
		ok(assignmentWith(7, rel(waitRelease, "warn"))), // the release, in the other mode, is not the state
		ok(assignmentWith(7, rel(waitRelease, "warn"))),
		ok(assignmentWith(8, rel(otherRel, "block"))), // somebody applied something else
		ok(assignmentWith(9, rel(otherRel, "block"), rel(waitRelease, "block"))),
	}}
	out, opened, err := runWait(t, s, time.Minute)
	if err != nil {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if opened != 1 || s.reads != 4 {
		t.Fatalf("opened %d, read %d times; want 1 and 4", opened, s.reads)
	}
	if !strings.Contains(out, "Generation 8") || !strings.Contains(out, "generation 9") {
		t.Fatalf("the moved generation and the confirming one are both reported:\n%s", out)
	}
}

// A read, a removal, then --wait: the removed state is never taken for the
// requested one, and the deadline exits 1.
func TestWaitTimesOutWithoutObservingTheState(t *testing.T) {
	s := &script{answers: []func() (*gateAssignment, error){ok(assignmentWith(10))}}
	out, opened, err := runWait(t, s, 30*time.Second)
	if code := exitCodeFor(err); code != 1 {
		t.Fatalf("exit %d (%v), want 1\n%s", code, err, out)
	}
	if !strings.Contains(err.Error(), "timed out without observing the requested release and mode") {
		t.Fatalf("err = %v", err)
	}
	if opened != 1 || s.reads < 6 || s.reads > 8 {
		t.Fatalf("opened %d, read %d times over 30s at 5s", opened, s.reads)
	}
}

func TestWaitStopsAtOnceWhenTheOutcomeCannotBeKnown(t *testing.T) {
	for name, answers := range map[string][]func() (*gateAssignment, error){
		"route absent":       {fails(assignmentUnknown("the gate answered 404"))},
		"unavailable":        {fails(assignmentUnknown("the gate answered 503"))},
		"refused mid-wait":   {ok(assignmentWith(1)), fails(assignmentUnknown("the gate refused your login (not_a_member)"))},
		"unreadable release": {ok(&gateAssignment{Generation: 2, ReleasesUnreadable: true})},
	} {
		t.Run(name, func(t *testing.T) {
			s := &script{answers: answers}
			out, _, err := runWait(t, s, time.Hour)
			if code := exitCodeFor(err); code != 2 {
				t.Fatalf("exit %d (%v), want 2\n%s", code, err, out)
			}
			if !strings.Contains(err.Error(), "outcome is unknown") || strings.Contains(err.Error(), "timed out") {
				t.Fatalf("err = %v", err)
			}
			if s.reads != len(answers) {
				t.Fatalf("read %d times, want %d: an unknown outcome stops polling", s.reads, len(answers))
			}
		})
	}
}

// gateServer is a Pushgate stand-in that records the bearer of every request.
func gateServer(t *testing.T, handle http.HandlerFunc) (*httptest.Server, *atomic.Value) {
	t.Helper()
	seen := &atomic.Value{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Method + " " + r.URL.Path + " " + r.Header.Get("Authorization"))
		handle(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, seen
}

func TestGateAssignmentReadSendsTheLoginOnlyToTheGatesOwnRoute(t *testing.T) {
	srv, seen := gateServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"connection_id":"github.com/testifysec/judge","generation":7,
			"releases":[{"release_id":"`+waitRelease+`","definition_id":"d","mode":"block"}],
			"presets":["signed"],"preset_modes":{"signed":"block"},"read_by":"user-1","read_at":"2026-11-25T12:00:00Z"}`)
	})
	r := newGateAssignmentReader(srv.URL, "github.com/testifysec/judge", "person-login", srv.Client())
	a, err := r.read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := seen.Load(); got != "GET /gh/testifysec/judge.git/assignment Bearer person-login" {
		t.Fatalf("request = %v", got)
	}
	if a.Generation != 7 || len(a.Releases) != 1 || !a.holds(waitRelease, "block") || a.holds(waitRelease, "warn") || a.PresetModes["signed"] != "block" {
		t.Fatalf("assignment = %+v", a)
	}
}

func TestGateAssignmentReadNeverFollowsTheLoginOffTheOrigin(t *testing.T) {
	elsewhere, elsewhereSeen := gateServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{}`) })
	gate, _ := gateServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/gh/testifysec/judge.git/assignment", http.StatusFound)
	})
	client := gate.Client()
	client.Transport.(*http.Transport).TLSClientConfig.RootCAs.AddCert(elsewhere.Certificate())
	r := newGateAssignmentReader(gate.URL, "github.com/testifysec/judge", "person-login", client)
	_, err := r.read(context.Background())
	if code := exitCodeFor(err); err == nil || code != 2 {
		t.Fatalf("a redirect off the origin was followed or not refused as unknown: exit %d, %v", code, err)
	}
	if elsewhereSeen.Load() != nil {
		t.Fatalf("the other host was reached: %v", elsewhereSeen.Load())
	}
}

func TestGateAssignmentReadMapsEveryNonAnswerToUnknown(t *testing.T) {
	for status, want := range map[int]string{
		http.StatusUnauthorized:       "unauthenticated",
		http.StatusForbidden:          "not_a_member",
		http.StatusNotFound:           "404",
		http.StatusServiceUnavailable: "503",
		http.StatusConflict:           "409",
	} {
		srv, _ := gateServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"error":"unauthenticated","class":"not_a_member"}`)
		})
		_, err := newGateAssignmentReader(srv.URL, "github.com/testifysec/judge", "person-login", srv.Client()).read(context.Background())
		if code := exitCodeFor(err); code != 2 || !strings.Contains(err.Error(), want) {
			t.Errorf("status %d: exit %d, %v (want %q)", status, code, err, want)
		}
	}
	// A 200 that is not an assignment is not one.
	srv, _ := gateServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `<html>`) })
	if _, err := newGateAssignmentReader(srv.URL, "github.com/testifysec/judge", "t", srv.Client()).read(context.Background()); exitCodeFor(err) != 2 {
		t.Errorf("a body that is not an assignment: %v", err)
	}
}

func TestBindPushgateWaitNeedsAPersonsLoginAndOpensNothingWithoutOne(t *testing.T) {
	stubPushgateDiscovery(t, "https://pushgate.dev", nil)
	opened := stubReviewOpener(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	var out bytes.Buffer
	err := runBindPushgate(context.Background(), &out, bindPushgateOpts{release: waitRelease, repo: "github.com/testifysec/judge",
		mode: "block", platformURL: "https://platform.testifysec.com", wait: true, timeout: time.Minute})
	if code := exitCodeFor(err); code != 2 || !strings.Contains(err.Error(), "cilock login") {
		t.Fatalf("exit %d, %v", code, err)
	}
	if len(*opened) != 0 {
		t.Fatalf("opened %v with no login to confirm the result", *opened)
	}
}

func TestBindPushgateWithoutWaitSaysHowToGetACheckedResult(t *testing.T) {
	stubPushgateDiscovery(t, "https://pushgate.dev", nil)
	stubReviewOpener(t)
	var out bytes.Buffer
	if err := runBindPushgate(context.Background(), &out, bindPushgateOpts{release: waitRelease, repo: "github.com/testifysec/judge",
		mode: "warn", platformURL: "https://platform.testifysec.com"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "--wait") {
		t.Fatalf("output:\n%s", out.String())
	}
}

func TestPolicyBindingsPushgateShowsTheGatesAssignment(t *testing.T) {
	srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
		_, _ = io.WriteString(w, `{"data":{"policyBindings":{"totalCount":0,"edges":[]}}}`)
		return strings.Contains(q, "CilockRepositoryBindings")
	})
	stubSession(t, srv.URL)
	prev := readGateAssignment
	t.Cleanup(func() { readGateAssignment = prev })
	var token string
	readGateAssignment = func(_ context.Context, _, repo, tok string) (*gateAssignment, error) {
		token = tok
		a := assignmentWith(7, rel(waitRelease, "block"))
		a.Presets, a.PresetModes = []string{"signed"}, map[string]string{"signed": "warn"}
		return a, nil
	}
	out, err := runCmd(t, PolicyBindingsCmd(), "pushgate", "--repo", "github.com/testifysec/judge", "--platform-url", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if token != "test-session-token" {
		t.Fatalf("the gate was read with %q, not the person's login", token)
	}
	for _, s := range []string{"generation 7", waitRelease, "block", "signed", "warn"} {
		if !strings.Contains(out, s) {
			t.Errorf("text lacks %q:\n%s", s, out)
		}
	}
	if strings.Contains(out, "could not be read") {
		t.Errorf("the not-readable note stays once the gate answers:\n%s", out)
	}

	readGateAssignment = func(context.Context, string, string, string) (*gateAssignment, error) {
		return nil, assignmentUnknown("the gate answered 503")
	}
	out, err = runCmd(t, PolicyBindingsCmd(), "pushgate", "--repo", "github.com/testifysec/judge", "--platform-url", srv.URL, "--json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"edge_assignments_read": false`) || !strings.Contains(out, "503") {
		t.Fatalf("json:\n%s", out)
	}
}

// A state that first holds after the deadline is a timeout, however the poll
// interval falls: the last read happens at the deadline, never past it.
func TestWaitNeverConfirmsAStateThatArrivedAfterTheDeadline(t *testing.T) {
	start := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	now := start
	var readsAt []time.Duration
	var out bytes.Buffer
	err := waitForAssignment(context.Background(), &out, waitRelease, "block", assignmentWait{
		read: func(context.Context) (*gateAssignment, error) {
			readsAt = append(readsAt, now.Sub(start))
			if now.Sub(start) >= 3*time.Second { // approved at 3s
				return assignmentWith(2, rel(waitRelease, "block")), nil
			}
			return assignmentWith(1), nil
		},
		open:     func() {},
		interval: 5 * time.Second,
		timeout:  time.Second,
		now:      func() time.Time { return now },
		sleep:    func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil },
	})
	if code := exitCodeFor(err); code != 1 {
		t.Fatalf("exit %d (%v), reads at %v; want 1\n%s", code, err, readsAt, out.String())
	}
	if last := readsAt[len(readsAt)-1]; last > time.Second {
		t.Fatalf("read at %v, past the 1s deadline", last)
	}
}

func TestBindPushgateWaitWithoutAnAdvertisedOriginIsUnknown(t *testing.T) {
	stubPushgateDiscovery(t, "", nil)
	stubReviewOpener(t)
	err := runBindPushgate(context.Background(), &bytes.Buffer{}, bindPushgateOpts{release: waitRelease, repo: "github.com/testifysec/judge",
		mode: "block", platformURL: "https://platform.testifysec.com", wait: true, timeout: time.Minute})
	if code := exitCodeFor(err); code != 2 {
		t.Fatalf("exit %d, %v; want 2", code, err)
	}
}

func TestWaitStopsWhenTheCommandIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := waitForAssignment(ctx, &bytes.Buffer{}, waitRelease, "block", assignmentWait{
		read:     func(context.Context) (*gateAssignment, error) { return assignmentWith(1), nil },
		open:     func() {},
		interval: time.Hour,
		timeout:  2 * time.Hour,
		now:      time.Now,
		sleep:    sleepCtx,
	})
	if code := exitCodeFor(err); code != 2 {
		t.Fatalf("exit %d, %v; want 2", code, err)
	}
}

// A read that finishes past the deadline confirms nothing, even when it shows
// the state: the clock moves during the GET.
func TestWaitNeverConfirmsAReadThatFinishedAfterTheDeadline(t *testing.T) {
	start := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	now := start
	reads := 0
	var out bytes.Buffer
	err := waitForAssignment(context.Background(), &out, waitRelease, "block", assignmentWait{
		read: func(context.Context) (*gateAssignment, error) {
			reads++
			if reads == 1 {
				return assignmentWith(1), nil
			}
			now = now.Add(2 * time.Second) // the GET outlives the deadline
			return assignmentWith(2, rel(waitRelease, "block")), nil
		},
		open:     func() {},
		interval: 5 * time.Second,
		timeout:  time.Second,
		now:      func() time.Time { return now },
		sleep:    func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil },
	})
	if code := exitCodeFor(err); code != 1 {
		t.Fatalf("exit %d (%v); want 1\n%s", code, err, out.String())
	}
}

func TestGateAssignmentReadRefusesAnotherRepositorysAssignment(t *testing.T) {
	srv, _ := gateServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"connection_id":"github.com/testifysec/other","generation":1,
			"releases":[{"release_id":"`+waitRelease+`","definition_id":"d","mode":"block"}]}`)
	})
	_, err := newGateAssignmentReader(srv.URL, "github.com/testifysec/judge", "t", srv.Client()).read(context.Background())
	if code := exitCodeFor(err); code != 2 {
		t.Fatalf("exit %d, %v; want 2", code, err)
	}
}

// The deadline covers the first read too: a first GET that returns past it
// cannot report "already assigned".
func TestWaitTheFirstReadIsBoundedByTheDeadline(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	opened := 0
	err := waitForAssignment(context.Background(), &bytes.Buffer{}, waitRelease, "block", assignmentWait{
		read: func(context.Context) (*gateAssignment, error) {
			now = now.Add(2 * time.Second)
			return assignmentWith(2, rel(waitRelease, "block")), nil
		},
		open:     func() { opened++ },
		interval: 5 * time.Second,
		timeout:  time.Second,
		now:      func() time.Time { return now },
		sleep:    func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil },
	})
	if code := exitCodeFor(err); code != 1 || opened != 0 {
		t.Fatalf("exit %d (%v), opened %d; want 1 and 0", code, err, opened)
	}
}

func TestGateAssignmentReadRefusesATruncatedAnswer(t *testing.T) {
	srv, _ := gateServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "4096")
		_, _ = io.WriteString(w, `{"connection_id":"github.com/testifysec/judge","generation":1,"releases":[]}`)
	})
	_, err := newGateAssignmentReader(srv.URL, "github.com/testifysec/judge", "t", srv.Client()).read(context.Background())
	if code := exitCodeFor(err); code != 2 {
		t.Fatalf("exit %d, %v; want 2", code, err)
	}
}
