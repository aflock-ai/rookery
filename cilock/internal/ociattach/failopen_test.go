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

package ociattach

// A model checker for the one property that matters about attaching VSAs:
// no registry race, timeout or partial failure may leave the image admitted
// when the latest verdict is FAILED. Design: docs/design/cilock-oci-attach.md,
// section 8c.
//
// How it works. One in-process ggcr registry holds an image and, optionally,
// some VSAs already attached. Two clients run Attach concurrently against it
// through a transport that stops at every request that reads or writes the
// referrers state (the referrers listing, a manifest PUT, a manifest DELETE).
// A controller picks which stopped client runs next, and for a write also
// whether it works or "times out": the client sees an error while the
// registry commits the write later, at any point the controller chooses (a
// ghost). Re-running from scratch with a different choice sequence each time
// (stateless depth-first search) visits every interleaving of those
// requests, with up to maxFaults late commits per run.
//
// At every state on every path a Kyverno-equivalent checker reads the
// registry the way Kyverno 1.19.1 does (the referrers listing, bundles whose
// artifactType starts with application/vnd.dev.sigstore.bundle, statements of
// the VSA predicate type) and applies the rule the customer policy has:
// every statement must pass, so the image is admitted only if the set is
// non-empty and every VSA in it is PASSED and fresh. The oracle compares that
// to the latest verdict committed so far, by when it was really made: its
// timestamp authority's genTime, which a scenario sets apart from the signed
// timeVerified only to model a signer clock that is wrong (8e).

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle/bundletest"
	dtimestamp "github.com/digitorus/timestamp"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/require"
)

// exhaustive runs every scenario instead of the quick subset:
//
//	go test ./internal/ociattach -run TestNoRaceAdmits -args -ociattach.exhaustive
var exhaustive = flag.Bool("ociattach.exhaustive", false, "run every attach race scenario, not the quick subset")

var (
	modelBase = time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	// freshness is the customer's "timeVerified within N minutes" rule.
	freshness = 30 * time.Minute
	// kyvernoReferrerLimit is attestationlimit in Kyverno 1.19.1
	// pkg/image/verifiers/cpol/cosign/sigstore.go: more referrers than this
	// is an error, which denies.
	kyvernoReferrerLimit = 50
)

func at(min int) time.Time { return modelBase.Add(time.Duration(min) * time.Minute) }

// vsaAt is a signed VSA about d with a verdict and a timeVerified,
// timestamped by an authority whose clock reads genTime.
func vsaAt(t *testing.T, tsa *bundletest.TSA, d name.Digest, verdict string, tv, genTime time.Time) dsse.Envelope {
	t.Helper()
	env, _ := bundletest.Signed(t, tsa.At(genTime), hexOf(d), bundletest.VSAType, map[string]any{
		"verificationResult": verdict,
		"timeVerified":       tv.Format(time.RFC3339Nano),
	})
	return env
}

// signed hands out one envelope per (verdict, time), signed once, so a
// schedule replayed in a fresh registry meets the same manifest digests.
type signed struct {
	tsa   *bundletest.TSA
	img   v1.Image // the same image in every run, so its digest is
	cache map[string]dsse.Envelope
}

func (s *signed) env(t *testing.T, d name.Digest, x seen) dsse.Envelope {
	k := d.DigestStr() + x.String()
	if e, ok := s.cache[k]; ok {
		return e
	}
	e := vsaAt(t, s.tsa, d, x.verdict, x.t, x.truth())
	s.cache[k] = e
	return e
}

// detRand is crypto/rand.Reader for the length of an exploration: a counter
// hashed, restarted for each run.
type detRand struct {
	mu   sync.Mutex
	n    uint64
	prev io.Reader
}

var det = &detRand{}

func (d *detRand) reset() { d.mu.Lock(); d.n = 0; d.mu.Unlock() }

func (d *detRand) Read(b []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := 0; i < len(b); {
		var c [8]byte
		binary.BigEndian.PutUint64(c[:], d.n)
		d.n++
		h := sha256.Sum256(c[:])
		i += copy(b[i:], h[:])
	}
	return len(b), nil
}

// seen is one VSA as the checker reads it.
type seen struct {
	verdict string
	t       time.Time // the signed timeVerified
	// g is the timestamp authority's genTime when it differs from t: the
	// signer's clock was wrong by g-t. Zero means the clocks agree.
	g time.Time
}

// truth is when the VSA was really made.
func (s seen) truth() time.Time {
	if s.g.IsZero() {
		return s.t
	}
	return s.g
}

func (s seen) String() string {
	out := fmt.Sprintf("%s@%d", s.verdict[:1], int(s.t.Sub(modelBase)/time.Minute))
	if !s.g.IsZero() {
		out += fmt.Sprintf("(g%d)", int(s.g.Sub(modelBase)/time.Minute))
	}
	return out
}

func setString(ss []seen) string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, s.String())
	}
	sort.Strings(out)
	return "{" + strings.Join(out, " ") + "}"
}

// kyvernoAdmits is the policy: every VSA statement must be PASSED and fresh,
// and a set with none, or more referrers than Kyverno reads, denies.
func kyvernoAdmits(s []seen, now time.Time) bool {
	if len(s) == 0 || len(s) > kyvernoReferrerLimit {
		return false
	}
	for _, x := range s {
		if x.verdict != "PASSED" || now.Sub(x.t) >= freshness || x.t.After(now) {
			return false
		}
	}
	return true
}

func parseSeen(e dsse.Envelope) (seen, bool) {
	var st struct {
		PredicateType string `json:"predicateType"`
		Predicate     struct {
			Result string    `json:"verificationResult"`
			Time   time.Time `json:"timeVerified"`
		} `json:"predicate"`
	}
	if json.Unmarshal(e.Payload, &st) != nil || st.PredicateType != bundletest.VSAType {
		return seen{}, false
	}
	s := seen{verdict: st.Predicate.Result, t: st.Predicate.Time}
	// Every model VSA carries one token; read its genTime directly, not
	// through the code under test.
	if tok, err := dtimestamp.Parse(e.Signatures[0].Timestamps[0].Data); err == nil && !tok.Time.Equal(s.t) {
		s.g = tok.Time
	}
	return s, true
}

// world is one fresh registry plus the record of everything it committed.
type world struct {
	inner http.Handler
	d     name.Digest
	mu    sync.Mutex
	// committed is every VSA that ever reached the registry, by timeVerified.
	committed map[time.Time]seen
}

func newWorld(t *testing.T, img v1.Image) *world {
	t.Helper()
	w := &world{
		inner:     registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0))),
		committed: map[time.Time]seen{},
	}
	tag, err := name.NewTag("reg.test/app:1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, img, remote.WithTransport(directRT{w})))
	h, err := img.Digest()
	require.NoError(t, err)
	w.d = tag.Context().Digest(h.String())
	return w
}

func (w *world) direct() Registry { return Registry{Transport: directRT{w}} }

// serve applies req to the registry and, when it stored a bundle manifest,
// records that the VSA committed.
func (w *world) serve(req *http.Request, body []byte) *http.Response {
	r := req.Clone(req.Context())
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	rec := httptest.NewRecorder()
	w.inner.ServeHTTP(rec, r)
	if req.Method == http.MethodPut && manifestPath.MatchString(req.URL.Path) && rec.Code < 300 {
		w.noteCommit(body)
	}
	if req.Method == http.MethodGet && referrersPath.MatchString(req.URL.Path) && rec.Code == http.StatusOK {
		sortReferrers(rec)
	}
	resp := rec.Result()
	resp.Request = req // ggcr resolves a relative Location against it
	return resp
}

// sortReferrers puts the listing in digest order. ggcr's registry builds it
// from a map, so its order differs between runs, and a replay of a schedule
// would meet a different sequence of requests.
func sortReferrers(rec *httptest.ResponseRecorder) {
	var im v1.IndexManifest
	if json.Unmarshal(rec.Body.Bytes(), &im) != nil {
		return
	}
	sort.Slice(im.Manifests, func(i, j int) bool { return im.Manifests[i].Digest.String() < im.Manifests[j].Digest.String() })
	b, err := json.Marshal(im)
	if err != nil {
		return
	}
	rec.Body.Reset()
	rec.Body.Write(b)
	rec.Header().Set("Content-Length", fmt.Sprint(len(b)))
}

func (w *world) noteCommit(manifest []byte) {
	var m v1.Manifest
	if json.Unmarshal(manifest, &m) != nil || m.ArtifactType != ocibundle.MediaType || len(m.Layers) != 1 {
		return
	}
	req, _ := http.NewRequest(http.MethodGet, "http://reg.test/v2/app/blobs/"+m.Layers[0].Digest.String(), nil)
	rec := httptest.NewRecorder()
	w.inner.ServeHTTP(rec, req)
	env, err := ocibundle.ToEnvelope(rec.Body.Bytes())
	if err != nil {
		return
	}
	if s, ok := parseSeen(env); ok {
		w.mu.Lock()
		w.committed[s.t] = s
		w.mu.Unlock()
	}
}

// view is what Kyverno would read from the registry right now.
func (w *world) view() ([]seen, error) {
	listed, err := referrers(w.d, w.direct())
	if err != nil {
		return nil, err
	}
	var out []seen
	for _, desc := range listed {
		e, err := fetchOne(w.d, desc.Digest, w.direct())
		if errors.Is(err, errNotBundle) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if s, ok := parseSeen(e); ok {
			out = append(out, s)
		}
	}
	return out, nil
}

func (w *world) latestCommitted() (seen, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var best seen
	found := false
	for _, s := range w.committed {
		if !found || s.truth().After(best.truth()) {
			best, found = s, true
		}
	}
	return best, found
}

var (
	manifestPath  = regexp.MustCompile(`/manifests/sha256:[0-9a-f]{64}$`)
	referrersPath = regexp.MustCompile(`/referrers/sha256:[0-9a-f]{64}$`)
)

// directRT reaches the registry with no scheduling and no faults.
type directRT struct{ w *world }

func (d directRT) RoundTrip(req *http.Request) (*http.Response, error) {
	body := []byte{}
	if req.Body != nil {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return nil, err
		}
	}
	return d.w.serve(req, body), nil
}

// ---- the scheduler -------------------------------------------------------

type gateKind string

const (
	gList   gateKind = "list"
	gPut    gateKind = "put"
	gDelete gateKind = "delete"
)

type gate struct {
	client int
	kind   gateKind
	req    *http.Request
	body   []byte
	grant  chan bool // true: late (the client times out; the registry commits later)
}

type ghost struct {
	client int
	kind   gateKind
	req    *http.Request
	body   []byte
}

type action struct {
	label string
	do    func()
}

type simulation struct {
	t       *testing.T
	w       *world
	mu      sync.Mutex
	cond    *sync.Cond
	running int
	blocked map[int]*gate
	ghosts  []*ghost
	faults  int
	timeout bool
}

var errInjectedTimeout = errors.New("injected: the request timed out")

type clientRT struct {
	s  *simulation
	id int
}

func (c clientRT) RoundTrip(req *http.Request) (*http.Response, error) {
	var kind gateKind
	switch {
	case req.Method == http.MethodGet && referrersPath.MatchString(req.URL.Path):
		kind = gList
	case req.Method == http.MethodPut && manifestPath.MatchString(req.URL.Path):
		kind = gPut
	case req.Method == http.MethodDelete && manifestPath.MatchString(req.URL.Path):
		kind = gDelete
	default:
		return directRT{c.s.w}.RoundTrip(req)
	}
	body := []byte{}
	if req.Body != nil {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return nil, err
		}
	}
	g := &gate{client: c.id, kind: kind, req: req, body: body, grant: make(chan bool, 1)}
	c.s.mu.Lock()
	c.s.blocked[c.id] = g
	c.s.running--
	c.s.cond.Broadcast()
	c.s.mu.Unlock()
	late := <-g.grant
	if late {
		return nil, errInjectedTimeout
	}
	return c.s.w.serve(req, body), nil
}

// actions lists what can happen next, in a fixed order.
func (s *simulation) actions(faultsAllowed int) []action {
	var acts []action
	ids := make([]int, 0, len(s.blocked))
	for id := range s.blocked {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	who := func(id int) string { return string(rune('A' + id)) }
	for _, id := range ids {
		g := s.blocked[id]
		resume := func(late bool) func() {
			return func() {
				delete(s.blocked, g.client)
				s.running++
				if late {
					s.faults++
					s.ghosts = append(s.ghosts, &ghost{client: g.client, kind: g.kind, req: g.req, body: g.body})
				}
				g.grant <- late
			}
		}
		acts = append(acts, action{label: who(id) + ":" + string(g.kind), do: resume(false)})
		if g.kind != gList && s.faults < faultsAllowed {
			acts = append(acts, action{label: who(id) + ":" + string(g.kind) + "(times out, commits later)", do: resume(true)})
		}
	}
	for i, g := range s.ghosts {
		acts = append(acts, action{label: "late " + who(g.client) + ":" + string(g.kind) + " commits", do: func() {
			s.ghosts = append(s.ghosts[:i:i], s.ghosts[i+1:]...)
			_ = s.w.serve(g.req, g.body).Body.Close()
		}})
	}
	return acts
}

// ---- scenarios -----------------------------------------------------------

type clientSpec struct {
	verdict string
	at      time.Time
	replace bool
	g       time.Time // genTime when the signer clock is wrong; zero when it agrees
}

type scenario struct {
	name   string
	init   []seen
	client []clientSpec
	// faults is how many requests per run may time out and commit later.
	faults int
}

type violation struct {
	trace string
	state string
	why   string
}

type report struct {
	runs          int
	violatingRuns int
	// persistent counts runs whose final state, with every late write applied,
	// is still a violation; silent is the part of those where no client
	// reported an error.
	persistent, silent int
	notConverged       int
	examples           []violation
}

type exploreOpts struct {
	maxFaults int
	maxRuns   int
}

// runOnce executes the scenario once, following prefix and then taking the
// first choice at every step. It returns the choices made and how many there
// were at each step.
func runOnce(t *testing.T, sc scenario, sg *signed, opts exploreOpts, prefix []int, rep *report) (taken, counts []int) {
	det.reset()
	w := newWorld(t, sg.img)
	s := &simulation{t: t, w: w, blocked: map[int]*gate{}}
	s.cond = sync.NewCond(&s.mu)

	for _, x := range sc.init {
		_, err := Attach(w.d, sg.env(t, w.d, x), false, w.direct())
		require.NoError(t, err)
	}
	errs := make([]error, len(sc.client))
	var wg sync.WaitGroup
	for i, c := range sc.client {
		env := sg.env(t, w.d, seen{verdict: c.verdict, t: c.at, g: c.g})
		reg := Registry{Transport: clientRT{s: s, id: i}, Options: []remote.Option{
			remote.WithRetryBackoff(remote.Backoff{Duration: time.Millisecond, Factor: 1, Steps: 1}),
		}}
		wg.Add(1)
		s.mu.Lock()
		s.running++
		s.mu.Unlock()
		go func(i int, c clientSpec) {
			defer wg.Done()
			_, errs[i] = Attach(w.d, env, c.replace, reg)
			s.mu.Lock()
			s.running--
			s.cond.Broadcast()
			s.mu.Unlock()
		}(i, c)
		// Start the clients one at a time, each until it first stops, so that
		// no two run together and every run of a schedule draws the same
		// random numbers.
		s.mu.Lock()
		for s.running > 0 {
			s.cond.Wait()
		}
		s.mu.Unlock()
	}

	var trace []string
	reported := false
	check := func() {
		why := w.violation()
		if why == "" || reported {
			return
		}
		reported = true
		rep.violatingRuns++
		if len(rep.examples) < 3 {
			v, _ := w.view()
			rep.examples = append(rep.examples, violation{trace: strings.Join(trace, " > "), state: setString(v), why: why})
		}
	}
	watchdog := time.AfterFunc(30*time.Second, func() {
		s.mu.Lock()
		s.timeout = true
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	defer watchdog.Stop()

	for step := 0; ; step++ {
		s.mu.Lock()
		for s.running > 0 && !s.timeout {
			s.cond.Wait()
		}
		if s.timeout {
			s.mu.Unlock()
			t.Fatalf("scenario %s hung; trace: %s", sc.name, strings.Join(trace, " > "))
		}
		check()
		acts := s.actions(opts.maxFaults)
		if len(acts) == 0 {
			s.mu.Unlock()
			break
		}
		idx := 0
		if step < len(prefix) {
			idx = prefix[step]
		}
		if idx >= len(acts) {
			s.mu.Unlock()
			t.Fatalf("scenario %s: replay diverged at step %d (%d actions, wanted #%d); trace: %s", sc.name, step, len(acts), idx, strings.Join(trace, " > "))
		}
		taken, counts = append(taken, idx), append(counts, len(acts))
		trace = append(trace, acts[idx].label)
		acts[idx].do()
		s.mu.Unlock()
	}
	wg.Wait()

	rep.runs++
	// With every late write applied the state is final. A violation that is
	// still there is the one an operator would find in production.
	if why := w.violation(); why != "" {
		rep.persistent++
		allOK := true
		for _, e := range errs {
			if e != nil {
				allOK = false
			}
		}
		if allOK {
			rep.silent++
		}
	}
	if !w.converges(t, sg) {
		rep.notConverged++
	}
	return taken, counts
}

// violation is non-empty when Kyverno would admit while the latest verdict
// committed to the registry is FAILED, or when a committed FAILED has
// vanished with nothing newer in its place (the invariant behind the first).
func (w *world) violation() string {
	v, err := w.view()
	if err != nil {
		return "" // an unreadable registry denies at Kyverno: fail closed
	}
	latest, ok := w.latestCommitted()
	if !ok {
		return ""
	}
	// The worst case for S: a moment at which no listed VSA is in the future
	// and, scenarios keeping their times within the freshness window, every
	// one is fresh. A signer clock running ahead makes that later than latest.
	allFresh := latest.t
	for _, x := range v {
		if x.t.After(allFresh) {
			allFresh = x.t
		}
	}
	allFresh = allFresh.Add(time.Minute)
	if kyvernoAdmits(v, allFresh) && latest.verdict == "FAILED" {
		return fmt.Sprintf("admitted %s although the latest verdict is %s", setString(v), latest)
	}
	return ""
}

// converges is the liveness check: after whatever happened, one fault-free
// re-verify that passes at a later time leaves exactly that VSA, admitted.
func (w *world) converges(t *testing.T, sg *signed) bool {
	final := seen{verdict: "PASSED", t: at(200)}
	if _, err := Attach(w.d, sg.env(t, w.d, final), true, w.direct()); err != nil {
		return false
	}
	v, err := w.view()
	return err == nil && len(v) == 1 && v[0] == final && kyvernoAdmits(v, final.t.Add(time.Minute))
}

func explore(t *testing.T, sc scenario, opts exploreOpts) report {
	t.Helper()
	img, err := random.Image(256, 1)
	require.NoError(t, err)
	sg := &signed{tsa: bundletest.NewTSA(t), img: img, cache: map[string]dsse.Envelope{}}
	// The same bytes in every run, so a manifest has the same digest in every
	// run and a replayed schedule meets the same registry.
	rand.Reader, det.prev = det, rand.Reader
	defer func() { rand.Reader = det.prev }()
	var rep report
	var prefix []int
	for {
		if rep.runs >= opts.maxRuns {
			t.Fatalf("scenario %s: more than %d schedules; raise maxRuns or cut the scenario", sc.name, opts.maxRuns)
		}
		taken, counts := runOnce(t, sc, sg, opts, prefix, &rep)
		next := -1
		for i := len(taken) - 1; i >= 0; i-- {
			if taken[i]+1 < counts[i] {
				next = i
				break
			}
		}
		if next < 0 {
			return rep
		}
		prefix = append(append([]int{}, taken[:next]...), taken[next]+1)
	}
}

func scenarios() []scenario {
	var out []scenario
	inits := []struct {
		name string
		set  []seen
	}{
		{"empty", nil},
		{"P5", []seen{{verdict: "PASSED", t: at(5)}}},
		{"F5", []seen{{verdict: "FAILED", t: at(5)}}},
		{"P5+F6", []seen{{verdict: "PASSED", t: at(5)}, {verdict: "FAILED", t: at(6)}}},
	}
	short := func(v string) string { return v[:1] }
	for _, in := range inits {
		for _, va := range []string{"PASSED", "FAILED"} {
			out = append(out, scenario{
				name: fmt.Sprintf("1client/init=%s/%s10", in.name, short(va)), init: in.set, faults: 2,
				client: []clientSpec{{verdict: va, at: at(10), replace: true}},
			})
			for _, vb := range []string{"PASSED", "FAILED"} {
				// A is the older verdict, B the newer, and the other way round.
				for _, order := range []string{"A<B", "A>B"} {
					ta, tb := at(10), at(20)
					if order == "A>B" {
						ta, tb = tb, ta
					}
					faults := 1
					if len(in.set) > 1 {
						// Two pre-existing VSAs mean two deletes per client; with a
						// late commit allowed the space is hours, so these run the
						// interleavings of the requests with no timeouts.
						faults = 0
					}
					out = append(out, scenario{
						name:   fmt.Sprintf("2clients/init=%s/A=%s%d,B=%s%d", in.name, short(va), int(ta.Sub(modelBase)/time.Minute), short(vb), int(tb.Sub(modelBase)/time.Minute)),
						init:   in.set,
						client: []clientSpec{{verdict: va, at: ta, replace: true}, {verdict: vb, at: tb, replace: true}},
						faults: faults,
					})
				}
			}
		}
	}
	// Signer clocks that are wrong (8e, #13535). fast is a PASSED made at 15
	// on a clock 13 minutes ahead, so it is signed 28; back is a FAILED made
	// at 30 on a clock 18 minutes behind, so it is signed 12. Each truly
	// sits on the other side of an honest verdict at 20 from where its
	// timeVerified puts it.
	fast := clientSpec{verdict: "PASSED", at: at(28), g: at(15), replace: true}
	back := seen{verdict: "FAILED", t: at(12), g: at(30)}
	honestP := clientSpec{verdict: "PASSED", at: at(20), replace: true}
	honestF := clientSpec{verdict: "FAILED", at: at(20), replace: true}
	out = append(out,
		scenario{name: "skew/init=F20/A=Pfast", init: []seen{{verdict: "FAILED", t: at(20)}}, client: []clientSpec{fast}, faults: 2},
		scenario{name: "skew/init=Fback/A=P20", init: []seen{back}, client: []clientSpec{honestP}, faults: 2},
		scenario{name: "skew/2clients/A=Fback(plain),B=P20", client: []clientSpec{{verdict: back.verdict, at: back.t, g: back.g}, honestP}, faults: 1},
		scenario{name: "skew/2clients/A=Pfast,B=F20", client: []clientSpec{fast, honestF}, faults: 1},
	)
	// The cases of the design's state table, explored one fault deeper.
	for _, sc := range out {
		if sc.name == "2clients/init=P5/A=F20,B=P10" || sc.name == "2clients/init=P5/A=P10,B=F20" || sc.name == "2clients/init=empty/A=P10,B=F20" {
			sc.faults = 2
			sc.name += "-deep"
			out = append(out, sc)
		}
	}
	if *exhaustive {
		return out
	}
	// The local ring runs the cases that matter most, in about half a minute.
	// -ociattach.exhaustive runs all of them; one scenario takes minutes, so
	// shard them with -run.
	quick := map[string]bool{
		"1client/init=P5/F10":                true,
		"1client/init=P5+F6/P10":             true,
		"2clients/init=empty/A=P10,B=F20":    true,
		"2clients/init=empty/A=F20,B=P10":    true,
		"2clients/init=empty/A=F10,B=P20":    true,
		"skew/init=F20/A=Pfast":              true,
		"skew/init=Fback/A=P20":              true,
		"skew/2clients/A=Fback(plain),B=P20": true,
		"skew/2clients/A=Pfast,B=F20":        true,
	}
	var picked []scenario
	for _, sc := range out {
		if quick[sc.name] {
			picked = append(picked, sc)
		}
	}
	return picked
}

// TestNoRaceAdmitsAnImageWhoseLatestVerdictIsFailed runs every scenario to
// exhaustion. It is the proof obligation of design section 8c. Each scenario
// is a subtest, so -run can shard them.
func TestNoRaceAdmitsAnImageWhoseLatestVerdictIsFailed(t *testing.T) {
	n, i := settleAttempts, settleInterval
	settleAttempts, settleInterval = 3, 0
	t.Cleanup(func() { settleAttempts, settleInterval = n, i })

	for _, sc := range scenarios() {
		t.Run(sc.name, func(t *testing.T) {
			rep := explore(t, sc, exploreOpts{maxFaults: sc.faults, maxRuns: 400000})
			t.Logf("%d schedules: fail-open at some point %d, still fail-open once every late write landed %d (no client saw an error in %d), not repaired by the next re-verify %d",
				rep.runs, rep.violatingRuns, rep.persistent, rep.silent, rep.notConverged)
			for _, e := range rep.examples {
				t.Logf("  e.g. %s\n       state %s: %s", e.trace, e.state, e.why)
			}
			require.Zero(t, rep.violatingRuns, "some interleaving admits an image whose latest verdict is FAILED")
			require.Zero(t, rep.notConverged, "some interleaving leaves a state the next re-verify cannot repair")
		})
	}
}
