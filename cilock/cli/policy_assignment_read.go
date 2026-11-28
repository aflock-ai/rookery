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

// A repository's Pushgate assignment, read from the gate with the person's own
// cilock login (docs/design/planned/pushgate-cli-assignment-readback.md §3).
//
// WHAT THIS MAY NOT DO.
//   - Send the login anywhere but the Pushgate origin the platform advertises
//     (publishNextStepPushgateOrigin), or follow a redirect off it. The
//     repository argument only names a path on that origin.
//   - Read "could not tell" as an answer. Every status but 200 with an
//     assignment, a refusal included, is an unknown outcome (exit 2), never
//     "not assigned" and never a timeout.
//   - Report a state it did not read. --wait confirms the release in the mode
//     from the gate's row, never from the page's say-so.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/config"
)

// Exit codes of --wait, as the design names them: 0 the state was observed,
// 1 the deadline passed without observing it, 2 the outcome is unknown.
const (
	waitExitTimedOut = 1
	waitExitUnknown  = 2
)

const (
	assignmentReadTimeout = 15 * time.Second
	assignmentBodyMax     = 1 << 20
)

// assignmentWaitInterval is how often --wait reads the gate. A var so tests
// do not sleep it out.
var assignmentWaitInterval = 5 * time.Second

type gateRelease struct {
	ReleaseID    string `json:"release_id"`
	DefinitionID string `json:"definition_id"`
	Mode         string `json:"mode"`
}

// gateAssignment is the gate's answer: one read of the connection row.
type gateAssignment struct {
	ConnectionID       string            `json:"connection_id"`
	Generation         int64             `json:"generation"`
	Releases           []gateRelease     `json:"releases"`
	ReleasesUnreadable bool              `json:"releases_unreadable,omitempty"`
	Presets            []string          `json:"presets"`
	PresetModes        map[string]string `json:"preset_modes"`
	ReadBy             string            `json:"read_by"`
	ReadAt             string            `json:"read_at"`
}

// holds is the state --wait confirms: this release, in this mode.
func (a *gateAssignment) holds(release, mode string) bool {
	if a == nil || a.ReleasesUnreadable {
		return false
	}
	for _, r := range a.Releases {
		if r.ReleaseID == release && r.Mode == mode {
			return true
		}
	}
	return false
}

// assignmentUnknown is an outcome the gate did not decide: exit 2.
func assignmentUnknown(format string, args ...any) error {
	return withExit(waitExitUnknown, fmt.Errorf(format, args...))
}

type gateAssignmentReader struct {
	repo   string
	url    string
	token  string
	client *http.Client
}

// newGateAssignmentReader reads repo (github.com/<owner>/<name>, already
// validated) from origin. base supplies the transport; its redirect policy is
// replaced so the login never leaves the origin.
func newGateAssignmentReader(origin, repo, token string, base *http.Client) *gateAssignmentReader {
	c := *base
	c.Timeout = assignmentReadTimeout
	c.CheckRedirect = config.SameOriginRedirect
	path := strings.TrimPrefix(repo, "github.com/")
	return &gateAssignmentReader{repo: repo, url: origin + "/gh/" + path + ".git/assignment", token: token, client: &c}
}

func (r *gateAssignmentReader) read(ctx context.Context) (*gateAssignment, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url, nil)
	if err != nil {
		return nil, assignmentUnknown("build the gate request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, assignmentUnknown("the gate could not be read: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // best-effort cleanup
	body, err := io.ReadAll(io.LimitReader(resp.Body, assignmentBodyMax))
	if err != nil {
		return nil, assignmentUnknown("the gate's answer could not be read: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		var refusal struct {
			Error string `json:"error"`
			Class string `json:"class"`
		}
		_ = json.Unmarshal(body, &refusal)
		why := strings.TrimSpace(refusal.Class + " " + refusal.Error)
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return nil, assignmentUnknown("the gate refused your login (%d %s); run `cilock login` again if it expired or lacks pushgate:policy-read", resp.StatusCode, cell(why))
		default:
			return nil, assignmentUnknown("the gate answered %d %s", resp.StatusCode, cell(why))
		}
	}
	var a gateAssignment
	if err := json.Unmarshal(body, &a); err != nil || a.ConnectionID == "" {
		return nil, assignmentUnknown("the gate answered 200 without an assignment")
	}
	// The answer must be about the repository asked for, wherever a
	// same-origin redirect took the request.
	if a.ConnectionID != r.repo {
		return nil, assignmentUnknown("the gate answered for %s, not %s", cell(a.ConnectionID), r.repo)
	}
	return &a, nil
}

// readGateAssignment reads repo's assignment on the platform's Pushgate with
// the person's login. A var so command tests need no gate.
var readGateAssignment = func(ctx context.Context, platformURL, repo, token string) (*gateAssignment, error) {
	origin := publishNextStepPushgateOrigin(platformURL)
	if origin == "" {
		return nil, assignmentUnknown("the platform does not advertise a Pushgate origin")
	}
	return newGateAssignmentReader(origin, repo, token, http.DefaultClient).read(ctx)
}

// assignmentWait is one --wait: how to read, how to open the review, and the
// clock, injectable so tests run the deadline without waiting it out.
type assignmentWait struct {
	read func(context.Context) (*gateAssignment, error)
	open func()
	// labels names releases in the applied report. Optional, display only,
	// and never able to change the outcome.
	labels   releaseLabeler
	interval time.Duration
	timeout  time.Duration
	now      func() time.Time
	sleep    func(context.Context, time.Duration) error
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func unknownOutcome(err error) error {
	return withExit(waitExitUnknown, fmt.Errorf("stopped waiting; the outcome is unknown: %w", err))
}

// checkChangeStart is what the first read decides before anything opens: a
// change that already holds opens nothing (stop, nil), and a replacement with
// neither release on the repository is refused (stop, exit 64). Every path that
// can open a replacement review runs it, the hand-off included.
func checkChangeStart(out io.Writer, c assignmentChange, first *gateAssignment) (bool, error) {
	if c.done(first) {
		if c.replaces == "" {
			_, _ = fmt.Fprintf(out, "Already assigned: %s is on %s in %s (generation %d). Nothing to open.\n", c.release, cell(first.ConnectionID), c.mode, first.Generation)
		} else {
			_, _ = fmt.Fprintf(out, "Already assigned: %s is on %s in %s and %s is not (generation %d). Nothing to open.\n", c.release, cell(first.ConnectionID), c.mode, c.replaces, first.Generation)
		}
		return true, nil
	}
	if c.replaces != "" && !first.has(c.replaces) && !first.has(c.release) {
		return true, usageError{fmt.Errorf("%s is not assigned to %s, so there is nothing to replace (it carries %s); drop --replaces to assign %s on its own",
			c.replaces, cell(first.ConnectionID), currentReleasesText(first), c.release)}
	}
	return false, nil
}

// waitForChange reads first: a state that already holds opens nothing.
// Otherwise it opens the review and reads every interval until the state
// holds (0), the deadline passes (1), or a read cannot decide (2). The deadline
// starts before the first read and bounds every read, and a read that finishes
// past it confirms nothing: no answer observed after the deadline is a result.
//
// A change that replaces a release refuses at once (64) when the repository
// carries neither release: there is nothing to replace, and opening a review
// for it would ask a person to approve something other than what was typed.
// When it holds, it reports the generation, every release now assigned with
// its mode, and each release taken off (printApplied).
func waitForChange(ctx context.Context, out io.Writer, c assignmentChange, w assignmentWait) error {
	p := assignmentPoll{w: w, ctx: ctx, deadline: w.now().Add(w.timeout), change: c}
	first, err := p.read()
	if err != nil {
		return err
	}
	if stop, err := checkChangeStart(out, c, first); stop {
		return err
	}
	w.open()
	seen := first.Generation
	_, _ = fmt.Fprintf(out, "\nWaiting up to %s for the gate to show %s (generation %d now)...\n", w.timeout, c.describe(), seen)
	if c.partial(first) {
		partialHint(out, c, first)
	}
	for remaining := p.deadline.Sub(w.now()); remaining > 0; remaining = p.deadline.Sub(w.now()) {
		if err := w.sleep(ctx, min(w.interval, remaining)); err != nil {
			return unknownOutcome(err)
		}
		a, err := p.read()
		if err != nil {
			return err
		}
		if c.done(a) {
			var labels map[string]gateReleaseLabel
			if w.labels != nil {
				labels = w.labels(ctx, idsOfChange(first, a))
			}
			printApplied(out, c, first, a, labels)
			return nil
		}
		if a.Generation != seen {
			if c.partial(a) {
				partialHint(out, c, a)
			} else {
				_, _ = fmt.Fprintf(out, "Generation %d recorded a different state; still waiting.\n", a.Generation)
			}
			seen = a.Generation
		}
	}
	return p.timedOut()
}

// assignmentPoll is one --wait's reads against its deadline.
type assignmentPoll struct {
	w        assignmentWait
	ctx      context.Context
	deadline time.Time
	change   assignmentChange
	seen     *int64          // the last generation read within the deadline
	last     *gateAssignment // the last row read within the deadline
}

func (p *assignmentPoll) timedOut() error {
	last := "no read finished within it"
	if p.seen != nil {
		last = fmt.Sprintf("the gate last showed generation %d", *p.seen)
	}
	if p.change.partial(p.last) {
		last += fmt.Sprintf(", with %s on in %s but %s still on", p.change.release, p.change.mode, p.change.replaces)
	}
	removed := ""
	if p.change.replaces != "" {
		removed = " (and the replaced release removed)"
	}
	return withExit(waitExitTimedOut, fmt.Errorf("timed out without observing the requested release and mode%s after %s; %s", removed, p.w.timeout, last))
}

// read is one read bounded by the deadline. A read that ends past it is a
// timeout whatever it shows; one that cannot decide is an unknown outcome.
func (p *assignmentPoll) read() (*gateAssignment, error) {
	readCtx, cancel := context.WithDeadline(p.ctx, p.deadline)
	a, err := p.w.read(readCtx)
	cancel()
	if p.w.now().After(p.deadline) {
		return nil, p.timedOut()
	}
	if err == nil && a.ReleasesUnreadable {
		err = errors.New("the gate cannot read this repository's release list")
	}
	if err != nil {
		return nil, unknownOutcome(err)
	}
	g := a.Generation
	p.seen = &g
	p.last = a
	return a, nil
}
