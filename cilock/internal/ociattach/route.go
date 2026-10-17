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

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// Route names, and the Kyverno verifyImages type that reads each.
const (
	RouteReferrers = "referrers"
	RouteCosignAtt = "cosign-att"

	KyvernoSigstoreBundle = "SigstoreBundle"
	KyvernoCosign         = "Cosign"
)

// AttachRoute is where attach writes for an image, and why. Design:
// docs/design/cilock-oci-attach.md, 8d.2 and 8d.3.
type AttachRoute struct {
	Name        string // RouteReferrers or RouteCosignAtt
	KyvernoType string // the verifyImages type that reads Name
	Reason      string // what the registry answered, in one line
	// Also lists the other routes that already hold cilock statements about
	// the image. Attach writes to them too, so a route that changes between
	// runs cannot leave an older verdict where a policy still reads it.
	Also []string
}

// ErrFallbackIndexHeld marks an image whose registry has no referrers API
// but whose sha256-<hex> fallback tag index already holds a cilock statement
// a policy reads. Kyverno type SigstoreBundle reads that index, cilock cannot
// edit it, and a verdict written only to .att would leave the older one
// readable there, so no route is safe.
var ErrFallbackIndexHeld = errors.New("the fallback tag index holds a cilock statement that cilock cannot replace")

// KyvernoTypeOf is the Kyverno verifyImages type that reads route.
func KyvernoTypeOf(route string) string {
	switch route {
	case RouteReferrers:
		return KyvernoSigstoreBundle
	case RouteCosignAtt:
		return KyvernoCosign
	}
	return ""
}

// DetectRoute decides the route the way Kyverno will read it, and lists the
// routes that already hold a cilock statement about d. It only reads.
//
// Kyverno reads referrers through go-containerregistry, which uses the API
// only for a 200 whose Content-Type is exactly the OCI index type; 404, 400,
// 406 and a 200 of another type make it read the sha256-<hex> tag; any other
// status is an error (ggcr v0.21.8 pkg/v1/remote/referrers.go:65-87). cilock
// decides the same way, except that a 405 also means "absent". An auth
// failure is an error, never "absent", and so is a missing image: the manifest
// must answer first, which also catches a base URL aimed at the wrong place.
// Where ggcr reads the fallback tag index and that index already holds a
// cilock statement, it returns ErrFallbackIndexHeld: no route can supersede it.
func DetectRoute(d name.Digest, reg Registry) (AttachRoute, error) {
	return detect(d, "", reg)
}

// RouteFor is DetectRoute for attaching env: Also counts only routes holding
// a statement of env's predicate type, the ones a policy for env would read.
func RouteFor(d name.Digest, env dsse.Envelope, reg Registry) (AttachRoute, error) {
	pt, err := checkEnvelope(env, d)
	if err != nil {
		return AttachRoute{}, err
	}
	return detect(d, pt, reg)
}

// detect is DetectRoute; with predicateType set, Also counts only statements
// of that type.
func detect(d name.Digest, predicateType string, reg Registry) (AttachRoute, error) {
	subject, err := remote.Head(d, reg.opts()...)
	if err != nil {
		return AttachRoute{}, fmt.Errorf("image %s: %w", d, err)
	}
	if subject.Digest.String() != d.DigestStr() {
		return AttachRoute{}, fmt.Errorf("registry answered %s for %s", subject.Digest, d.DigestStr())
	}
	present, fallback, reason, err := referrersAPI(d, reg)
	if err != nil {
		return AttachRoute{}, err
	}
	r := AttachRoute{Name: RouteCosignAtt, Reason: reason}
	if present {
		r.Name = RouteReferrers
	}
	r.KyvernoType = KyvernoTypeOf(r.Name)

	// Without the API, ggcr and so Kyverno still read bundles from the
	// sha256-<hex> fallback tag index. cilock cannot edit that index (see
	// admit), so a statement already there would stay readable beside a
	// newer verdict written to .att: refuse rather than pick a route.
	if fallback {
		held, err := Fetch(d, predicateType, reg)
		if err != nil {
			return AttachRoute{}, fmt.Errorf("fallback tag index of %s: %w", d, err)
		}
		if len(held) > 0 {
			return AttachRoute{}, fmt.Errorf("%w: %s has %d in its sha256-<hex> tag index, which Kyverno type SigstoreBundle reads (%s)", ErrFallbackIndexHeld, d, len(held), reason)
		}
	}

	// With the API, an .att tag written earlier is the neighbour to stay on.
	if r.Name == RouteReferrers {
		att, err := FetchCosignAtt(d, predicateType, reg)
		if err != nil {
			return AttachRoute{}, err
		}
		if len(att) > 0 {
			r.Also = append(r.Also, RouteCosignAtt)
		}
	}
	return r, nil
}

// referrersAPI asks GET /v2/<name>/referrers/<digest> and classifies the
// answer: present is the API as ggcr reads it, and fallback that ggcr reads
// the sha256-<hex> tag index instead. It goes through remote.Referrers, so
// the request carries the caller's auth and transport, and watches the one
// response it cares about.
func referrersAPI(d name.Digest, reg Registry) (present, fallback bool, reason string, err error) {
	w := &statusWatch{base: reg.transport(), path: "/v2/" + d.RepositoryStr() + "/referrers/" + d.DigestStr()}
	_, lerr := remote.Referrers(d, append(reg.opts(), remote.WithTransport(w))...)
	status, ctype, seen := w.result()
	if !seen {
		if lerr != nil {
			return false, false, "", fmt.Errorf("referrers API of %s: %w", d.Context(), lerr)
		}
		return false, false, "", fmt.Errorf("referrers API of %s: no response was observed", d.Context())
	}
	what := fmt.Sprintf("GET %s answered %d", w.path, status)
	switch {
	case status == http.StatusOK && ctype == string(types.OCIImageIndex):
		return true, false, what + " with an OCI index", nil
	case status == http.StatusOK:
		return false, true, fmt.Sprintf("%s with Content-Type %q, which Kyverno does not read as the referrers API", what, ctype), nil
	case status == http.StatusMethodNotAllowed:
		// ggcr errors on a 405, so Kyverno type SigstoreBundle cannot read
		// this registry at all, fallback index included; the .att tag is the
		// route that works.
		return false, false, what + " (Kyverno type SigstoreBundle errors on this registry)", nil
	case status == http.StatusNotFound || status == http.StatusBadRequest || status == http.StatusNotAcceptable:
		return false, true, what, nil
	}
	if lerr != nil {
		return false, false, "", fmt.Errorf("referrers API of %s: %s: %w", d.Context(), what, lerr)
	}
	return false, false, "", fmt.Errorf("referrers API of %s: %s", d.Context(), what)
}

// statusWatch records the status and Content-Type of the last response to
// exactly path (a repository may itself be named "referrers/...").
type statusWatch struct {
	base   http.RoundTripper
	path   string
	mu     sync.Mutex
	status int
	ctype  string
	seen   bool
}

func (s *statusWatch) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := s.base.RoundTrip(req)
	if err == nil && req.URL.Path == s.path {
		s.mu.Lock()
		s.status, s.ctype, s.seen = resp.StatusCode, resp.Header.Get("Content-Type"), true
		s.mu.Unlock()
	}
	return resp, err
}

func (s *statusWatch) result() (int, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status, s.ctype, s.seen
}

// CheckEnvelope applies the §2.2 rule other attach targets share: an in-toto
// DSSE envelope, signed, whose statement names d. It returns the predicate
// type.
func CheckEnvelope(env dsse.Envelope, d name.Digest) (string, error) { return checkEnvelope(env, d) }

// VerdictTime is the order --replace gives a VSA (8c rule 3, 8e): its signed
// timeVerified, cross-checked against the envelope's RFC 3161 tokens. Other
// attach targets order by it so every route supersedes the same way.
type VerdictTime struct{ v verdictTime }

// Supersedes reports whether a VSA at a may remove, or make stale, one at b.
func (a VerdictTime) Supersedes(b VerdictTime) bool { return a.v.supersedes(b.v) }

// Time is the signed timeVerified.
func (a VerdictTime) Time() time.Time { return a.v.tv }

// SignedTime reads the VerdictTime of a VSA already attached. One whose time
// cannot be trusted comes back unorderable, which supersedes nothing, rather
// than as an error.
func SignedTime(env dsse.Envelope, predicateType string) (VerdictTime, error) {
	v, err := signedTime(env, predicateType)
	return VerdictTime{v}, err
}

// MineTime is SignedTime for the VSA being attached with --replace, with
// Attach's refusals: it must be orderable.
func MineTime(env dsse.Envelope, predicateType string) (VerdictTime, error) {
	v, err := mineTime(env, predicateType)
	return VerdictTime{v}, err
}
