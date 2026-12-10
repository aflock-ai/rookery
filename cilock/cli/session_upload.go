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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/cilock/agentevent"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/cilock/internal/sessionupload"
	agentsession "github.com/aflock-ai/rookery/plugins/attestors/agent-session"
)

// Segments (agent-sessions.md 4, 13.2, 13.3). A checkpoint names the segment
// of records [uploaded, treeHead.size), where uploaded is what the platform
// last acknowledged in the epoch, and the segment is sent only after the
// collection naming it is written: a segment stored for a checkpoint that was
// never written could never be promoted, and the platform refuses any later
// range that overlaps it. A segment the platform does not acknowledge stops
// the session's uploads (deliver). An upload never fails the action.

const segmentUploadTimeout = 30 * time.Second

// sessionUploader is where one action's segments go: platform is "" when the
// action is offline, repository "" outside a GitHub repository; either empty
// uploads nothing. The repository is informational (X-Repository): capture
// consent is the tenant's, never a repository's. A nil uploader does nothing.
type sessionUploader struct {
	platform   string
	repository string
	// dir is where lookupRepository finds the repository; "" when it is
	// already named.
	dir string
}

// segmentClient is the HTTP client segments go out on; tests replace it.
var segmentClient = http.DefaultClient

// originRepository is github.com/<owner>/<name> of dir's origin remote, in
// the platform's spelling (sessionupload.RemoteRepository); tests replace it.
var originRepository = func(dir string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", "-C", dir, "remote", "get-url", "origin").Output() // #nosec G204 -- fixed argv; dir is the action's own working directory
	if err != nil {
		return "", err
	}
	repo := sessionupload.RemoteRepository(string(out))
	if repo == "" {
		// The remote is never quoted: an https origin may carry a token.
		return "", errors.New("origin names no GitHub repository the platform keys")
	}
	return repo, nil
}

// newSessionUploader is the uploader of an action ro signs: no platform
// offline. It never waits: its repository is looked up later
// (lookupRepository), after the session's platform is checked (observe).
func newSessionUploader(ro options.RunOptions) *sessionUploader {
	u := &sessionUploader{dir: ro.WorkingDir}
	if !ro.Offline && ro.PlatformURL != "" && config.RequireSecurePlatformURL(ro.PlatformURL) == nil {
		u.platform = auth.NormalizeURL(ro.PlatformURL)
	}
	if u.dir == "" {
		u.dir = "."
	}
	return u
}

// lookupRepository names the action's repository from its working
// directory's origin remote, none outside a GitHub repository, which the
// upload door's X-Repository cannot name. It runs git and may wait, so it
// runs after observe: an action against another platform marks the session
// before anything here can stall.
func (u *sessionUploader) lookupRepository() {
	if u == nil || u.dir == "" {
		return
	}
	dir := u.dir
	u.dir = ""
	repo, err := originRepository(dir)
	if err != nil {
		log.Debugf("agent-session: no GitHub origin remote (%v); this action uploads no segment", err)
		return
	}
	u.repository = repo
}

// uploadStatePath is where harness's upload state lives, beside its record.
func uploadStatePath(st agentevent.Store, harness string) string {
	return filepath.Join(st.Dir, harness+".upload")
}

// plan builds the segment the checkpoint of synced names, or nil: an online
// action in a GitHub repository, the session not withheld and its platform
// this one, the tenant's capture on at the session's baseline revision, the
// log grown since prev, and records past the acknowledged size. Every action,
// offline included, first settles a segment an earlier action staged. It
// errs, and the action carries no checkpoint, when the upload state cannot be
// read or a settlement cannot be saved: a newer signed head would replace the
// record that decides a staged segment. The caller holds the session's
// checkpoint.
func (u *sessionUploader) plan(st agentevent.Store, h string, s agentevent.Session, adapter string, synced agentevent.Synced, prev *agentevent.Head) (*sessionupload.Request, error) {
	path := uploadStatePath(st, h)
	state, err := settledState(path, synced)
	if err != nil {
		return nil, err
	}
	if u == nil || u.platform == "" {
		return nil, nil
	}
	// The platform is checked for every online action, in a GitHub
	// repository or not: an action against another platform withholds the
	// session before its records could ride a later segment to the first.
	if !state.Withheld && sawForeign(st, h) {
		withhold(path, &state, "an action inside it named another platform or ran as another agent")
	}
	if state.Withheld || !u.onPlatform(path, &state) || u.repository == "" {
		return nil, nil
	}
	from, cur := state.Uploaded, synced.State.Head
	before := agentevent.Head{}
	if prev != nil {
		before = *prev
	}
	if cur.Size <= before.Size || from >= cur.Size {
		return nil, nil
	}
	if !agentevent.UploadSegment(u.consent(st, path, &state, false), nil, before, cur) {
		return nil, nil
	}
	if state.Owed != nil {
		return nil, nil // the owed segment goes first, byte for byte (deliver)
	}
	return u.stage(path, &state, s, adapter, synced, from), nil
}

// settledState is the session's upload state at path for synced's epoch,
// with a segment an earlier action staged settled and saved (settleStaged).
// It errs when the state cannot be read or the settlement saved.
func settledState(path string, synced agentevent.Synced) (sessionupload.State, error) {
	state, err := sessionupload.LoadState(path)
	if err != nil {
		return state, fmt.Errorf("reading the session's upload state: %w", err)
	}
	if state.Epoch != synced.State.Epoch {
		state = nextEpoch(state, synced.State.Epoch)
	}
	if state.Staged != nil {
		settleStaged(&state, synced)
		if err := saveState(path, state); err != nil {
			return state, fmt.Errorf("recording the outcome of a staged segment: %w", err)
		}
	}
	return state, nil
}

// stage builds the segment of records [from, head) and writes it to the
// upload state as staged, or returns nil: no segment is named.
func (u *sessionUploader) stage(path string, state *sessionupload.State, s agentevent.Session, adapter string, synced agentevent.Synced, from uint64) *sessionupload.Request {
	cur := synced.State.Head
	// After an owed segment, never before it: the cap must not withhold the
	// segment a written checkpoint names. A backlog whose bytes are over the cap is never read: reading it holds
	// it whole in memory, and since the cursor would never move, every later
	// action would read it again. The session stops uploading for good.
	if backlog := synced.State.Offset - state.UploadedOffset; backlog > sessionupload.MaxObjectBytes {
		withhold(path, state, fmt.Sprintf("records [%d, %d) take %d bytes, over the platform's %d", from, cur.Size, backlog, sessionupload.MaxObjectBytes))
		return nil
	}
	req, err := buildSegment(s, adapter, synced, from)
	if errors.Is(err, errSegmentOverCap) {
		withhold(path, state, fmt.Sprintf("segment [%d, %d): %v", from, cur.Size, err))
		return nil
	} else if err != nil {
		log.Warnf("agent-session: building segment [%d, %d): %v; this checkpoint names no segment", from, cur.Size, err)
		return nil
	}
	req.Repository, req.Platform, req.CaptureRevision = u.repository, u.platform, state.CaptureRevision
	// The exact bytes are on disk before the checkpoint names them, or the
	// checkpoint names no segment: a written checkpoint's segment must
	// survive a failed write at deliver and a rewritten transcript.
	state.Staged = req
	if !saveUploadState(path, *state) {
		log.Warnf("agent-session: segment [%d, %d) could not be staged; this checkpoint names no segment", from, cur.Size)
		return nil
	}
	return req
}

// settleStaged decides a segment an earlier action staged and never settled
// (its process died, or its write at deliver failed). In the session's epoch
// the session's record decides: when the epoch's last signed checkpoint names
// exactly the staged segment's digest (ResolveCheckpoint records it with the
// checkpoint), its collection was written and the segment is owed; otherwise
// it is dropped. Every action settles before it can sign a newer checkpoint
// (plan), so the last one is the staging action's. From an earlier epoch it is
// owed: its collection may name it, the rewritten transcript cannot rebuild
// it, and in a closed epoch a range no checkpoint promotes blocks nothing.
func settleStaged(state *sessionupload.State, synced agentevent.Synced) {
	staged := state.Staged
	state.Staged = nil
	written := staged.SHA256 != "" && synced.State.CheckpointSegment == staged.SHA256
	if state.Owed == nil && (staged.Epoch != synced.State.Epoch || written) {
		state.Owed, state.OwedAttempts, state.OwedWait = staged, 0, 0
		return
	}
	log.Debugf("agent-session: segment [%d, %d) was staged for a collection that was not written; it is not sent", staged.From, staged.To)
}

// onPlatform holds the session's segments to the first platform it uploads
// to: a second holds none of the prefix the next segment would extend, so a
// change withholds the session. It reports whether this action's platform is
// the session's.
func (u *sessionUploader) onPlatform(path string, state *sessionupload.State) bool {
	switch {
	case state.Platform == "":
		state.Platform = u.platform
		return saveUploadState(path, *state)
	case state.Platform != u.platform:
		return withhold(path, state, "its segments go to "+state.Platform+", and this action names "+u.platform)
	}
	return true
}

// observe checks this online action's platform against the session's as soon
// as the live session is found, before the action takes the checkpoint (it
// may be held by another action) or can fail in any other way. It never
// waits and never writes the upload state: a mismatch creates a marker beside
// it (foreignPath), which no action removes and which withholds the session
// at its next plan or deliver.
func (u *sessionUploader) observe(st agentevent.Store, h string) {
	if u == nil || u.platform == "" {
		return
	}
	state, err := loadUploadState(uploadStatePath(st, h))
	if err != nil {
		// The platform cannot be checked: mark the session, so the check's
		// answer is not lost once the state is readable again.
		log.Warnf("agent-session: reading the session's upload state: %v; this session uploads no more segments", err)
		markForeign(st, h)
		return
	}
	if state.Platform == "" || state.Platform == u.platform {
		return
	}
	markForeign(st, h)
}

// markForeign records that an action inside harness's session named another
// platform or ran as another agent. It never waits; nothing removes the
// marker. When the marker cannot be created (a store out of inodes), the
// upload state is withheld in place (withholdInPlace), which needs no new
// file.
func markForeign(st agentevent.Store, harness string) {
	f, err := createMarker(foreignPath(st, harness))
	if err == nil {
		_ = f.Close()
		return
	}
	if werr := withholdInPlace(uploadStatePath(st, harness)); werr != nil {
		log.Warnf("agent-session: recording a foreign action in the session: %v", errors.Join(err, werr))
	}
}

// withheldState is the upload state of a withheld session, shorter than any
// state SaveState writes, so it overwrites one in place within its blocks.
var withheldState = []byte(`{"withheld":true}`)

// withholdInPlace overwrites the upload state at path, in its own file, with
// a withheld session. A missing state is no session that could upload: its
// consent baseline is in it.
func withholdInPlace(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0) // #nosec G304 -- <store dir>/<validated UUID>.upload
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	_, werr := f.WriteAt(withheldState, 0)
	return errors.Join(werr, f.Truncate(int64(len(withheldState))), f.Sync(), f.Close())
}

// loadUploadState reads the upload state for observe, and createMarker
// creates the foreign marker; tests replace them to fail.
var (
	loadUploadState = sessionupload.LoadState
	createMarker    = func(path string) (*os.File, error) {
		return os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- <store dir>/<validated UUID>.foreign
	}
)

// foreignPath marks a session one of whose actions named another platform or
// ran as another agent.
func foreignPath(st agentevent.Store, harness string) string {
	return filepath.Join(st.Dir, harness+".foreign")
}

// sawForeign reports whether an action of the session named another
// platform; a marker that cannot be checked counts as one.
func sawForeign(st agentevent.Store, harness string) bool {
	_, err := os.Stat(foreignPath(st, harness))
	return !errors.Is(err, os.ErrNotExist)
}

// nextEpoch is state for a new epoch: the chain restarts at record 0, and the
// platform, the consent baseline, a withholding and an owed segment are kept.
// The owed segment stays under its own epoch (its request names it) and is
// sent, byte for byte, before anything in the new epoch is named: a written
// checkpoint of the old epoch names it, and the rewritten transcript can no
// longer rebuild it.
func nextEpoch(state sessionupload.State, epoch int) sessionupload.State {
	return sessionupload.State{
		Epoch: epoch, Platform: state.Platform, Withheld: state.Withheld, CaptureRevision: state.CaptureRevision,
		Owed: state.Owed, OwedAttempts: state.OwedAttempts, OwedWait: state.OwedWait, Staged: state.Staged,
	}
}

// withhold stops the session's uploads and says why; it reports false.
func withhold(path string, state *sessionupload.State, why string) bool {
	log.Warnf("agent-session: this session uploads no more segments: %s", why)
	state.Withheld, state.Owed, state.Staged = true, nil, nil
	saveUploadState(path, *state)
	return false
}

// errSegmentOverCap: the segment object is over the platform's size cap.
var errSegmentOverCap = errors.New("the segment object is over the platform's 8 MiB")

// saveState writes the upload state; tests replace it to fail a write.
var saveState = sessionupload.SaveState

// saveUploadState writes state and reports whether it was written.
func saveUploadState(path string, state sessionupload.State) bool {
	if err := saveState(path, state); err != nil {
		log.Warnf("agent-session: recording the session's uploads: %v", err)
		return false
	}
	return true
}

// readRecords reads a segment's records; tests count its calls.
var readRecords = agentevent.ReadRecords

func buildSegment(s agentevent.Session, adapter string, synced agentevent.Synced, from uint64) (*sessionupload.Request, error) {
	to := synced.State.Head.Size
	salt, err := hex.DecodeString(s.Salt)
	if err != nil {
		return nil, err
	}
	records, err := readRecords(synced.State.Transcript, salt, synced.Leaves, from, to)
	if err != nil {
		return nil, err
	}
	scan, err := sessionupload.NewScanner()
	if err != nil {
		return nil, err
	}
	records, redacted := sessionupload.Redact(salt, records, scan)
	if redacted > 0 {
		log.Infof("agent-session: %d of %d records held a secret and are uploaded as redaction markers", redacted, len(records))
	}
	obj, err := sessionupload.Encode(sessionupload.Header{
		Session: s.ID, Epoch: synced.State.Epoch, From: from, To: to, Salt: s.Salt, Harness: adapter, Adapter: adapter,
	}, records)
	if err != nil {
		return nil, err
	}
	if len(obj) > sessionupload.MaxObjectBytes {
		return nil, fmt.Errorf("%w: %d bytes compressed", errSegmentOverCap, len(obj))
	}
	sum := sha256.Sum256(obj)
	return &sessionupload.Request{
		Session: s.ID, Epoch: synced.State.Epoch, From: from, To: to,
		TreeRoot: synced.State.Head.Root, Frontier: sessionupload.Frontier(synced.Leaves[:from]),
		Node: s.Node, StartedAt: s.StartedAt, Nonce: s.Nonce,
		SHA256: hex.EncodeToString(sum[:]), Object: obj, EndOffset: synced.State.Offset,
	}, nil
}

// segmentOf is the predicate's segment for req.
func segmentOf(req *sessionupload.Request) *agentsession.Segment {
	if req == nil {
		return nil
	}
	return &agentsession.Segment{SHA256: req.SHA256, From: req.From, To: req.To, Bytes: int64(len(req.Object))}
}

// deliver sends the segment of this checkpoint (req) when the collection
// naming it was written, and records what the platform acknowledged. epoch is
// the epoch the checkpoint was taken in. Only an acknowledgment moves the
// session on. No answer (a network error, 401, 408, 429, 5xx) keeps the exact
// request owed: it is sent again, byte for byte, at a later eligible action
// (idempotent on the same sha, 13.3), at most maxOwedAttempts times with a
// backoff counted in actions, and never rebuilt; nothing new is named while it
// is owed. Every other answer (a refusal, capture off, no door) withholds the
// session at once. It logs and never fails. The caller holds the session's
// checkpoint.
func (u *sessionUploader) deliver(st agentevent.Store, h string, epoch int, req *sessionupload.Request, outcome collectionOutcome) {
	if u == nil || u.platform == "" || u.repository == "" {
		return
	}
	path := uploadStatePath(st, h)
	state, err := sessionupload.LoadState(path)
	if err != nil {
		log.Warnf("agent-session: %v; no segment sent", err)
		return
	}
	if state.Epoch != epoch {
		state = nextEpoch(state, epoch)
	}
	if !state.Withheld && sawForeign(st, h) {
		withhold(path, &state, "an action inside it named another platform or ran as another agent")
	}
	// An owed segment goes first, its exact bytes; nothing new was named
	// while it is owed (plan).
	if state.Withheld {
		return
	}
	// This checkpoint's staged segment is settled: owed when its collection
	// was written, dropped when it was not. An unknown outcome (the write
	// failed, and may have stored the collection) keeps it staged: the next
	// action starts a new epoch and settles it as owed. A failed write leaves
	// it staged for the next action to settle (settleStaged), and this one
	// still sends a written one.
	settleOwn(path, &state, req, outcome)
	send := u.due(path, &state)
	if send == nil {
		return
	}
	// Capture is read again, from the platform, before every PUT, a retry
	// included. A read that fails sends nothing and moves nothing.
	if !u.consent(st, path, &state, true) {
		return
	}
	// The bearer comes first: without one nothing is sent and nothing moves.
	ctx, cancel := context.WithTimeout(context.Background(), segmentUploadTimeout)
	defer cancel()
	bearer, err := bearerWithin(ctx, u.platform)
	if err != nil {
		log.Warnf("agent-session: segment [%d, %d) not sent: %v", send.From, send.To, err)
		return
	}
	// A foreign action may have marked the session while the capture read or
	// the exchange was in flight: look again with nothing left to wait on but
	// the PUT itself.
	if sawForeign(st, h) {
		withhold(path, &state, "an action inside it named another platform or ran as another agent")
		return
	}
	recordAnswer(path, &state, send, u.send(ctx, bearer, send))
}

// due is the owed request this action sends, or nil: none is owed, it is
// owed to another platform than this action's (which withholds the session),
// or it waits out its backoff.
func (u *sessionUploader) due(path string, state *sessionupload.State) *sessionupload.Request {
	send := state.Owed
	if send == nil || state.Platform != send.Platform {
		return nil
	}
	// The PUT goes to this action's platform, so it must be the one the
	// request is owed to, whatever the state read before this.
	if send.Platform != u.platform {
		withhold(path, state, "its segments go to "+send.Platform+", and this action names "+u.platform)
		return nil
	}
	if state.OwedWait > 0 {
		state.OwedWait-- // backoff, counted in actions
		saveUploadState(path, *state)
		return nil
	}
	return send
}

// settleOwn settles the segment this checkpoint staged (req, or nil): owed
// when its collection was written, dropped when it was not, and kept staged
// on an unknown outcome. A failed write leaves it staged for the next action
// to settle (settleStaged).
func settleOwn(path string, state *sessionupload.State, req *sessionupload.Request, outcome collectionOutcome) {
	if req == nil || outcome == collectionUnknown {
		return
	}
	state.Staged = nil
	if outcome == collectionWritten && state.Owed == nil {
		state.Owed, state.OwedAttempts, state.OwedWait = req, 0, 0
	}
	saveUploadState(path, *state)
}

// recordAnswer records what the platform answered to send: an
// acknowledgment moves the session on, no answer counts an attempt and backs
// off (withholding after maxOwedAttempts), and any other answer withholds.
func recordAnswer(path string, state *sessionupload.State, send *sessionupload.Request, res sessionupload.Result) {
	switch res {
	case sessionupload.Stored:
		if send.Epoch == state.Epoch && send.To > state.Uploaded {
			state.Uploaded, state.UploadedOffset = send.To, send.EndOffset
		}
		state.Owed, state.OwedAttempts, state.OwedWait = nil, 0, 0
	case sessionupload.Retry:
		state.OwedAttempts++
		if state.OwedAttempts >= maxOwedAttempts {
			withhold(path, state, fmt.Sprintf("segment [%d, %d) got no answer %d times", send.From, send.To, state.OwedAttempts))
			return
		}
		state.OwedWait = 1<<(state.OwedAttempts-1) - 1 // 0, 1, 3, 7 actions
	default:
		withhold(path, state, fmt.Sprintf("segment [%d, %d) was not acknowledged (%s)", send.From, send.To, res))
		return
	}
	saveUploadState(path, *state)
}

// maxOwedAttempts is how many times a segment that got no answer is sent
// before the session stops uploading.
const maxOwedAttempts = 5

// send PUTs req as the enrolled agent holding bearer and logs what became of
// it.
func (u *sessionUploader) send(ctx context.Context, bearer string, req *sessionupload.Request) sessionupload.Result {
	// No redirect is followed: a 303 (or a 301/302 the client rewrites) turns
	// the PUT into a GET whose 200 would read as stored. A redirect is no
	// answer.
	c := *segmentClient
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := sessionupload.Put(ctx, &c, u.platform, bearer, req)
	if res == sessionupload.Stored {
		log.Debugf("agent-session: segment [%d, %d) stored", req.From, req.To)
	} else {
		log.Warnf("agent-session: segment [%d, %d) not stored (%s): %v", req.From, req.To, res, err)
	}
	return res
}

// consent reports whether the tenant's capture allows this session to upload
// now. fresh reads the platform, never the cache: every PUT does, so no body
// is sent after an opt-out made while the action ran. The baseline is the
// revision read when the session started (recordStartCapture), before any of
// its records were logged; no baseline, off, an answer with no revision (a
// platform from before revisions), or another revision (capture changed,
// perhaps off and on again, since the session's records began) withholds the
// session and drops what it owes. A read that fails allows nothing and
// changes nothing.
func (u *sessionUploader) consent(st agentevent.Store, path string, state *sessionupload.State, fresh bool) bool {
	if state.CaptureRevision == nil {
		return withhold(path, state, "no capture revision was read when the session started")
	}
	got, err := u.capture(st, fresh)
	allows := err == nil && got.On && got.Revision != nil && *got.Revision == *state.CaptureRevision
	if !allows && err == nil && !fresh {
		// A kept answer never withholds on its own: it may be another
		// session's delayed read, older than this session's baseline. Only
		// the platform's own answer decides.
		return u.consent(st, path, state, true)
	}
	switch {
	case err != nil:
		log.Warnf("agent-session: reading the tenant's capture setting: %v; no segment this time", err)
		return false
	case !got.On:
		return withhold(path, state, "the tenant's capture is off")
	case got.Revision == nil:
		return withhold(path, state, "the platform's capture answer carries no revision")
	case *state.CaptureRevision != *got.Revision:
		return withhold(path, state, fmt.Sprintf("the tenant's capture changed (revision %d, then %d)", *state.CaptureRevision, *got.Revision))
	}
	return true
}

// recordStartCapture reads the tenant's capture when a session is minted,
// before any of its records can be uploaded, and records its revision as the
// session's consent baseline with the platform its segments go to. A start
// that is offline (platform ""), finds records already logged, cannot read
// the setting, or reads off records no baseline, and the session never
// uploads. It never fails the start.
func recordStartCapture(st agentevent.Store, harness, platform, transcript string) {
	if platform == "" || config.RequireSecurePlatformURL(platform) != nil {
		return // offline (--platform-url ""), or no platform to ask
	}
	platform = auth.NormalizeURL(platform) // the spelling every action compares
	// The transcript must hold nothing before the read and still nothing
	// after it: consent read with a record already logged would cover a
	// record logged before it.
	if !transcriptEmpty(transcript) {
		log.Debugf("agent-session: the transcript held records at the start; this session uploads no segment")
		return
	}
	path := uploadStatePath(st, harness)
	state, err := sessionupload.LoadState(path)
	if err != nil || state.CaptureRevision != nil || state.Platform != "" {
		return
	}
	u := &sessionUploader{platform: platform}
	got, err := u.capture(st, true)
	if err != nil || !got.On || got.Revision == nil || !transcriptEmpty(transcript) {
		log.Debugf("agent-session: no capture baseline at the start (%v); this session uploads no segment", err)
		return
	}
	rev := *got.Revision
	state.Platform, state.CaptureRevision = platform, &rev
	saveUploadState(path, state)
}

// transcriptEmpty reports whether the transcript at path holds no bytes: not
// written yet, or empty.
func transcriptEmpty(path string) bool {
	fi, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	return err == nil && fi.Size() == 0
}

// capture is the capture setting of the agent's tenant (the tenant of the
// bearer; the repository is sent for display only): the platform's answer,
// kept for sessionupload.CaptureTTL in the store per platform and agent. An
// answer that cannot be read is an error and is not kept. fresh skips the
// cache.
func (u *sessionUploader) capture(st agentevent.Store, fresh bool) (sessionupload.Capture, error) {
	cache := sessionupload.CaptureCache{Path: filepath.Join(st.Dir, "capture.json")}
	key := u.platform + " " + st.Agent
	if got, ok := cache.Lookup(key); ok && !fresh {
		return got, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), admittedHeadTimeout)
	defer cancel()
	bearer, err := bearerWithin(ctx, u.platform)
	if err != nil {
		return sessionupload.Capture{}, err
	}
	c := *segmentClient
	c.CheckRedirect = config.SameOriginRedirect
	got, err := sessionupload.GetCapture(ctx, &c, u.platform, bearer, u.repository)
	if err != nil {
		return sessionupload.Capture{}, err
	}
	if err := cache.Remember(key, got); err != nil {
		log.Debugf("agent-session: keeping the capture setting: %v", err)
	}
	return got, nil
}
