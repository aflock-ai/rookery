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
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/cilock/agentevent"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/cilock/internal/sessionupload"
	agentsession "github.com/aflock-ai/rookery/plugins/attestors/agent-session"
	agentsessionusage "github.com/aflock-ai/rookery/plugins/attestors/agent-session-usage"
)

// Checkpoints ride attested actions (agent-sessions.md section 4, 13.1): when
// the enrolled agent that signs an action has a live session here, the
// action's collection carries an agent-session/v0.2 record of the session's
// current tree head. Capture never stops an action: a failure is reported in
// the command's output and the action is signed without the record.

// pushSignerStep is the collection the push signer signs: push-metadata, the
// metadata-only collection of pushgate-agent-policy-contract.md.
const pushSignerStep = "push-metadata"

const admittedHeadTimeout = 10 * time.Second

// checkpointOut is where a failed checkpoint is reported; tests replace it.
var checkpointOut io.Writer = os.Stderr

// sessionSigner is the SPIFFE ID of the enrolled agent that signs ro, or
// "" for any other signer. Tests that sign offline with a file key replace it.
var sessionSigner = func(ro options.RunOptions) string { return ro.ResolvedAgentPrincipal() }

// pendingCheckpoint is the agent-session record of an action being signed,
// which holds the session's checkpoint until resolve, and the usage record
// beside it (nil when the count failed). The zero value is no record.
type pendingCheckpoint struct {
	cp      *agentsession.Attestor
	usage   *agentsessionusage.Attestor
	st      agentevent.Store
	harness string
	release func()
	// up sends segment, the segment cp names (or nil), once the collection
	// is written (session_upload.go).
	up      *sessionUploader
	segment *sessionupload.Request
}

func (p pendingCheckpoint) attestor() attestation.Attestor {
	if p.cp == nil {
		return nil
	}
	return p.cp
}

// records are the records the action's collection carries: the checkpoint
// and, when it was counted, its usage; none without a checkpoint.
func (p pendingCheckpoint) records() []attestation.Attestor {
	if p.cp == nil {
		return nil
	}
	if p.usage == nil {
		return []attestation.Attestor{p.cp}
	}
	return []attestation.Attestor{p.cp, p.usage}
}

// collectionOutcome is what became of the collection carrying a checkpoint.
type collectionOutcome int

const (
	// collectionUnwritten: no write was tried; nothing carries the head.
	collectionUnwritten collectionOutcome = iota
	// collectionWritten: the collection was written and stored.
	collectionWritten
	// collectionUnknown: a write was tried and failed, and may still have
	// published the collection.
	collectionUnknown
)

// resolve records the head as the session's last signed checkpoint when the
// collection carrying it was written (a failed wrapped command included) and
// drops the pending take when it was never written. An unknown outcome leaves
// the take pending, so the next action starts a new epoch rather than name a
// previous that a published collection may already follow. The hold is
// released either way.
func (p pendingCheckpoint) resolve(outcome collectionOutcome) {
	if p.release == nil {
		return
	}
	defer p.release()
	defer p.up.deliver(p.st, p.harness, p.cp.Epoch, p.segment, outcome)
	if outcome == collectionUnknown {
		log.Warnf("agent-session: whether this action's collection was stored is unknown; the session's next checkpoint starts a new epoch")
		return
	}
	written := outcome == collectionWritten
	segment := ""
	if p.segment != nil {
		segment = p.segment.SHA256
	}
	if err := p.st.ResolveCheckpoint(p.harness, p.cp.Epoch, agentevent.Head(p.cp.TreeHead), written, segment); err != nil {
		log.Warnf("agent-session: recording the outcome of this action's checkpoint: %v; the next action starts a new epoch", err)
	}
}

// sessionCheckpoint is the agent-session record for the action ro signs with
// attestors, the resolved set (detection included), or none when no session
// of the signing agent is live.
func sessionCheckpoint(ctx context.Context, ro options.RunOptions, attestors []attestation.Attestor) pendingCheckpoint {
	principal := sessionSigner(ro)
	if principal == "" {
		return pendingCheckpoint{} // only an enrolled agent's actions are checkpoints
	}
	action := sessionActionFor(ro)
	if action == actionPush && !isPushSignerSet(attestors) {
		action = actionAttest
	}
	p, err := buildSessionCheckpoint(ctx, principal, action, func(ctx context.Context, id string, epoch int) (*agentevent.Head, uint64, error) {
		return fetchAdmitted(ctx, ro.PlatformURL, id, epoch)
	}, func() *sessionUploader { return newSessionUploader(ro) })
	if err != nil {
		if !errors.Is(err, agentevent.ErrNoLiveSession) && !errors.Is(err, agentevent.ErrSessionEnded) {
			// Loud, in the command's own output: a gate in block mode refuses
			// a push whose collection has no checkpoint (session.absent).
			_, _ = fmt.Fprintf(checkpointOut, "cilock: agent-session checkpoint failed: %v; this action carries no session checkpoint, so a gate in block mode refuses its push (session.absent)\n", err)
		}
		return pendingCheckpoint{}
	}
	return p
}

// withSessionCheckpoint adds records (pendingCheckpoint.records) to
// attestors, in place of an agent-session or agent-session-usage named with
// -a (neither can attest unfilled), or returns attestors as they are when
// there are none.
func withSessionCheckpoint(attestors []attestation.Attestor, records []attestation.Attestor) []attestation.Attestor {
	if len(records) == 0 {
		return attestors
	}
	out := attestors[:0:0]
	for _, a := range attestors {
		if !isSessionRecord(a.Name()) {
			out = append(out, a)
		}
	}
	return append(out, records...)
}

// isSessionRecord names the records cilock fills beside an action.
func isSessionRecord(name string) bool {
	return name == agentsession.Name || name == agentsessionusage.Name
}

// The actions of agent-sessions.md 13.1 that cilock itself signs.
const (
	actionRun    = "run"
	actionAttest = "attest"
	actionPush   = "push"
)

// sessionActionFor is the action the signing command named: cilock run sets
// none, so a run is a run whatever it wraps and whatever its step is named.
func sessionActionFor(ro options.RunOptions) string {
	if ro.SessionAction == "" {
		return actionRun
	}
	return ro.SessionAction
}

// attestAction is cilock attest's action: the push signer's collection (the
// metadata-only command of pushgate-agent-policy-contract.md, cilock attest
// --step push-metadata -a git -a git-changes -a alps-evidence) is a push, any
// other an attest. A push-metadata step naming any other set of attestors (one
// missing, or one more, such as an SBOM) is not the push signer's collection.
func attestAction(step string, attestors []string) string {
	if step != pushSignerStep || len(attestors) != len(pushSignerAttestors) {
		return actionAttest
	}
	for _, want := range pushSignerAttestors {
		if !slices.Contains(attestors, want) {
			return actionAttest
		}
	}
	return actionPush
}

// isPushSignerSet reports a resolved attestor set that is exactly the push
// signer's collection: its attestors and the foundation ones the command
// carries (command-run, material, product), nothing a flag or detection added
// and nothing --no-default-attestor removed.
func isPushSignerSet(attestors []attestation.Attestor) bool {
	want := append([]string{attestorCommandRun, attestorNameMaterial, attestorNameProduct}, pushSignerAttestors...)
	var names []string
	for _, a := range attestors {
		if n := a.Name(); !isSessionRecord(n) {
			names = append(names, n)
		}
	}
	if len(names) != len(want) {
		return false
	}
	for _, n := range want {
		if !slices.Contains(names, n) {
			return false
		}
	}
	return true
}

// pushSignerAttestors are the attestors the push signer's collection names.
var pushSignerAttestors = []string{attestorNameGit, "git-changes", "alps-evidence"}

// ErrNoCaptureTier: a session with no recorded capture tier (started by
// hand, or by a cilock that did not record one) carries no checkpoint.
var ErrNoCaptureTier = errors.New("the session's capture tier is unknown (it was started by hand, or by an older cilock); start it again through the harness hook (cilock agent hook install) to resume checkpoints")

// admittedHeadFunc reads the head the platform last admitted for a session's
// epoch: nil and revision 0 when it has none.
type admittedHeadFunc func(ctx context.Context, session string, epoch int) (*agentevent.Head, uint64, error)

// uploader, when not nil, is called once a live session is found, for the
// uploader of the checkpoint's segment.
func buildSessionCheckpoint(ctx context.Context, principal, action string, admitted admittedHeadFunc, uploader func() *sessionUploader) (pendingCheckpoint, error) {
	st, err := agentSessionStore(principal)
	if err != nil {
		return pendingCheckpoint{}, err
	}
	// Both harness ids set is decided by the nearest harness ancestor, never
	// by CILOCK_SESSION_ID: that would name the outer harness's session for
	// an action the inner one runs.
	adapter, harness, err := harnessFromEnv()
	if err != nil {
		return pendingCheckpoint{}, err
	}
	st.Adapter = adapter
	h, _, err := st.Live(os.Getenv("CILOCK_SESSION_ID"), harness)
	if errors.Is(err, agentevent.ErrOtherAgent) {
		// Another enrolled agent (perhaps of another tenant) acted inside
		// this harness session: its records are in the transcript, so the
		// owning agent's session may upload none of them.
		markForeign(st, harness)
	}
	if err != nil {
		return pendingCheckpoint{}, err
	}
	var up *sessionUploader
	if uploader != nil {
		up = uploader()
	}
	// The platform is checked as soon as the live session is found, before
	// the checkpoint is taken (another action may hold it), the transcript
	// read or the admitted head fetched, so an action against another
	// platform withholds the session however the rest of it fails.
	up.observe(st, h)
	up.lookupRepository()
	release, err := st.HoldCheckpoint(h)
	if err != nil {
		return pendingCheckpoint{}, err
	}
	cp, usage, segment, err := heldCheckpoint(ctx, st, h, adapter, action, admitted, up)
	if err != nil {
		release()
		return pendingCheckpoint{}, err
	}
	return pendingCheckpoint{cp: cp, usage: usage, st: st, harness: h, release: release, up: up, segment: segment}, nil
}

// heldCheckpoint builds the record, the usage beside it and the segment it
// names, while the action holds the checkpoint. A failed count is reported and
// the checkpoint signed without its usage (decision 9 of tokens-signed.md).
func heldCheckpoint(ctx context.Context, st agentevent.Store, h, adapter, action string, admitted admittedHeadFunc, up *sessionUploader) (*agentsession.Attestor, *agentsessionusage.Attestor, *sessionupload.Request, error) {
	synced, err := st.Checkpoint(h)
	if err != nil {
		return nil, nil, nil, err
	}
	// The session as the sync read it, under the same lock: a resume by hand
	// since Live has cleared the tier.
	s := synced.Session
	var cp *agentsession.Attestor
	var segment *sessionupload.Request
	if s.Tier == "" {
		err = ErrNoCaptureTier
	} else {
		cp, segment, err = checkpointRecord(ctx, st, h, adapter, s, action, synced, admitted, up)
	}
	if err != nil {
		// No collection carries this take: drop it.
		return nil, nil, nil, errors.Join(err, st.ResolveCheckpoint(h, synced.State.Epoch, synced.State.Head, false, ""))
	}
	usage, err := sessionUsage(st, h, s, synced, cp)
	if err != nil {
		_, _ = fmt.Fprintf(checkpointOut, "cilock: agent-session-usage failed: %v; this action's checkpoint is signed without its token usage\n", err)
		usage = nil
	}
	return cp, usage, segment, nil
}

// checkpointRecord is the record of synced for action: previous is the
// session's last checkpoint, or for a push the platform's admitted head. Its
// segment is the one up plans, or none.
func checkpointRecord(ctx context.Context, st agentevent.Store, h, adapter string, s agentevent.Session, action string, synced agentevent.Synced, admitted admittedHeadFunc, up *sessionUploader) (*agentsession.Attestor, *sessionupload.Request, error) {
	prev := synced.Previous
	var revision *uint64
	if action == actionPush {
		head, rev, err := admitted(ctx, s.ID, synced.State.Epoch)
		if err != nil {
			return nil, nil, fmt.Errorf("reading the platform's admitted head: %w", err)
		}
		prev, revision = head, &rev
	}
	consistency, err := proveFrom(synced, prev)
	if err != nil {
		return nil, nil, err
	}
	adapterName := firstNonEmpty(s.Adapter, adapter)
	segment, err := up.plan(st, h, s, adapterName, synced, prev)
	if err != nil {
		return nil, nil, err
	}
	rec := agentsession.Attestor{
		Session: agentsession.Session{
			ID: s.ID, Agent: s.Agent, Node: s.Node, StartedAt: s.StartedAt, Nonce: s.Nonce, Parent: s.Parent,
			Harness: adapterName, HarnessSession: h,
		},
		Action:           action,
		TreeHead:         agentsession.Head(synced.State.Head),
		AdmittedRevision: revision,
		Consistency:      consistency,
		Epoch:            synced.State.Epoch,
		Capture:          agentsession.Capture{Tier: s.Tier, Adapter: adapterName},
		Segment:          segmentOf(segment),
	}
	if prev != nil {
		p := agentsession.Head(*prev)
		rec.Previous = &p
	}
	cp, err := agentsession.NewCheckpoint(rec)
	if err != nil {
		return nil, nil, err
	}
	return cp, segment, nil
}

// proveFrom is the consistency proof from prev to the synced head. prev must
// be a prefix of the epoch's log: a head the log does not extend (another
// epoch's, or a fork the platform admitted) has no proof, and the record is
// not signed.
func proveFrom(synced agentevent.Synced, prev *agentevent.Head) ([]string, error) {
	if prev == nil {
		return []string{}, nil
	}
	if prev.Size > uint64(len(synced.Leaves)) || agentevent.HeadOf(synced.Leaves[:prev.Size]) != *prev {
		return nil, fmt.Errorf("the previous head (size %d) is not a prefix of epoch %d of this session's log", prev.Size, synced.State.Epoch)
	}
	p, err := agentevent.ConsistencyProof(synced.Leaves, int(prev.Size)) // #nosec G115 -- bounded by len(Leaves) above
	if err != nil {
		return nil, err
	}
	out := make([]string, len(p))
	for i := range p {
		out[i] = hex.EncodeToString(p[i][:])
	}
	return out, nil
}

// fetchAdmitted is fetchAdmittedHead; tests replace it.
var fetchAdmitted = fetchAdmittedHead

// admittedHeadBearer and admittedHeadClient are the enrolled agent's bearer
// and the HTTP client fetchAdmittedHead uses; tests replace them.
var (
	admittedHeadBearer = enrolledAgentBearer
	admittedHeadClient = http.DefaultClient
)

// fetchAdmittedHead reads GET /api/agent-sessions/{session}/epochs/{epoch}/head
// as the enrolled agent (agent-sessions.md 13.1): 404 is no admitted head. A
// 429, from the credential exchange or from the read, is retried with backoff
// while the admittedHeadTimeout budget lasts, and only then is an error.
func fetchAdmittedHead(ctx context.Context, platform, session string, epoch int) (*agentevent.Head, uint64, error) {
	if platform == "" {
		platform = config.DefaultPlatformURL
	}
	if err := config.RequireSecurePlatformURL(platform); err != nil {
		return nil, 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, admittedHeadTimeout)
	defer cancel()
	for attempt := 0; ; attempt++ {
		head, rev, wait, err := admittedHeadOnce(ctx, platform, session, epoch)
		if !wait.throttled {
			return head, rev, err
		}
		d := max(wait.retryAfter, admittedHeadBackoff<<attempt)
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) < d {
			return nil, 0, fmt.Errorf("the platform rate-limited reading the admitted head %d time(s) within %s: %w", attempt+1, admittedHeadTimeout, err)
		}
		if err := admittedHeadSleep(ctx, d); err != nil {
			return nil, 0, fmt.Errorf("the platform rate-limited reading the admitted head: %w", err)
		}
	}
}

// admittedHeadBackoff is the first wait after a 429 with no usable
// Retry-After; each retry doubles it.
const admittedHeadBackoff = 500 * time.Millisecond

// admittedHeadSleep waits d or until ctx ends; tests replace it.
var admittedHeadSleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// throttle is a 429 and the Retry-After it named (zero when none).
type throttle struct {
	throttled  bool
	retryAfter time.Duration
}

// admittedHeadOnce is one exchange (the process's cached one when it holds
// one) and one read.
func admittedHeadOnce(ctx context.Context, platform, session string, epoch int) (*agentevent.Head, uint64, throttle, error) {
	bearer, err := bearerWithin(ctx, platform)
	if err != nil {
		if after, ok := auth.AgentExchangeThrottled(err); ok {
			return nil, 0, throttle{true, after}, err
		}
		return nil, 0, throttle{}, err
	}
	u := strings.TrimSuffix(platform, "/") + "/api/agent-sessions/" + url.PathEscape(session) + fmt.Sprintf("/epochs/%d/head", epoch)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, throttle{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/json")
	c := *admittedHeadClient
	c.CheckRedirect = config.SameOriginRedirect
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, throttle{}, err
	}
	defer resp.Body.Close() //nolint:errcheck // best-effort cleanup
	if resp.StatusCode == http.StatusTooManyRequests {
		after := time.Duration(0)
		if n, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && n > 0 {
			after = time.Duration(n) * time.Second
		}
		return nil, 0, throttle{true, after}, errors.New("the platform answered 429")
	}
	head, rev, err := parseAdmittedHead(resp.StatusCode, io.LimitReader(resp.Body, 4096))
	return head, rev, throttle{}, err
}

// bearerWithin is admittedHeadBearer bounded by ctx: the exchange takes no
// context, so a slow one is abandoned (it finishes in the background) rather
// than holding the action past the deadline.
func bearerWithin(ctx context.Context, platform string) (string, error) {
	type result struct {
		bearer string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		b, err := admittedHeadBearer(platform)
		done <- result{b, err}
	}()
	select {
	case r := <-done:
		return r.bearer, r.err
	case <-ctx.Done():
		return "", fmt.Errorf("the agent credential exchange: %w", ctx.Err())
	}
}

func parseAdmittedHead(status int, body io.Reader) (*agentevent.Head, uint64, error) {
	switch status {
	case http.StatusNotFound:
		return nil, 0, nil
	case http.StatusOK:
	default:
		return nil, 0, fmt.Errorf("the platform answered %d", status)
	}
	var got struct {
		Size     *uint64 `json:"size"`
		Root     string  `json:"root"`
		Revision *uint64 `json:"revision"`
	}
	if err := json.NewDecoder(body).Decode(&got); err != nil || got.Size == nil || got.Revision == nil {
		return nil, 0, errors.New("the platform's admitted head is not {size, root, revision}")
	}
	if b, err := hex.DecodeString(got.Root); err != nil || len(b) != 32 || hex.EncodeToString(b) != got.Root {
		return nil, 0, errors.New("the platform's admitted root is not 64 lowercase hex")
	}
	return &agentevent.Head{Size: *got.Size, Root: got.Root}, *got.Revision, nil
}
