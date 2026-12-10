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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/agentevent"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/cilock/internal/sessionupload"
	agentsession "github.com/aflock-ai/rookery/plugins/attestors/agent-session"
)

// segmentDoor is the platform's upload door as contract 13.3 states it: the
// owner headers, the digest, the header against the path, the records, and
// the frontier and leaves folding to X-Tree-Root at X-Tree-Size; 201 stored,
// 200 the same bytes again, 409 an overlap. status, when set, answers first.
type segmentDoor struct {
	t      *testing.T
	mu     sync.Mutex
	status int
	stored map[[3]uint64]string // (epoch, from, to) -> sha256
	got    [][]byte             // records of every stored segment, in order
	puts   int
	// capture and revision are what GET /api/agent-sessions/capture answers
	// (noRevision omits the revision); captureReads counts the reads. A PUT
	// whose X-Capture-Revision is not revision gets 403, as the platform's.
	capture      string
	revision     int
	noRevision   bool
	captureReads int
	// duringRead, when set, runs as a capture read is answered.
	duringRead func()
}

var segmentPath = regexp.MustCompile(`^/api/agent-sessions/([0-9a-f-]{36})/epochs/(\d+)/segments/(\d+)-(\d+)$`)

func (d *segmentDoor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.URL.Path == "/api/agent-sessions/capture" {
		d.captureReads++
		if d.duringRead != nil {
			d.duringRead()
		}
		if repo := r.URL.Query().Get("repository"); (repo != "" && repo != "github.com/acme/app") || r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "wrong repository or bearer", http.StatusBadRequest)
			return
		}
		rev := `,"revision":` + strconv.Itoa(d.revision)
		if d.noRevision {
			rev = ""
		}
		_, _ = w.Write([]byte(`{"capture":"` + d.capture + `","mode":"observe"` + rev + `}`))
		return
	}
	d.puts++
	if d.status != 0 {
		w.WriteHeader(d.status)
		return
	}
	if r.Header.Get("X-Capture-Revision") != strconv.Itoa(d.revision) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	t := d.t
	m := segmentPath.FindStringSubmatch(r.URL.Path)
	require.NotNil(t, m, r.URL.Path)
	require.Equal(t, http.MethodPut, r.Method)
	require.Equal(t, "Bearer tok", r.Header.Get("Authorization"))
	require.Equal(t, "github.com/acme/app", r.Header.Get("X-Repository"))
	from, _ := strconv.ParseUint(m[3], 10, 64)
	to, _ := strconv.ParseUint(m[4], 10, 64)
	require.Equal(t, m[4], r.Header.Get("X-Tree-Size"))
	require.Equal(t, agentsession.SessionID(sessionTestPrincipal, r.Header.Get("X-Session-Node"), r.Header.Get("X-Session-Started-At"), r.Header.Get("X-Session-Nonce")), m[1], "the owner headers do not recompute the session")
	body, err := io.ReadAll(r.Body)
	require.NoError(t, err)
	sum := sha256.Sum256(body)
	require.Equal(t, hex.EncodeToString(sum[:]), r.Header.Get("X-Segment-Sha256"))

	dec, err := zstd.NewReader(bytes.NewReader(body))
	require.NoError(t, err)
	plain, err := io.ReadAll(dec)
	dec.Close()
	require.NoError(t, err)
	head, rest, _ := bytes.Cut(plain, []byte("\n"))
	var h sessionupload.Header
	strict := json.NewDecoder(bytes.NewReader(head))
	strict.DisallowUnknownFields()
	require.NoError(t, strict.Decode(&h))
	require.Equal(t, [4]any{1, m[1], m[2], from}, [4]any{h.V, h.Session, strconv.Itoa(h.Epoch), h.From})
	require.Equal(t, to, h.To)
	recs := bytes.Split(rest, []byte("\n"))
	require.Len(t, recs, int(to-from)) //nolint:gosec // test sizes
	salt, err := hex.DecodeString(h.Salt)
	require.NoError(t, err)
	var frontier []string
	if f := r.Header.Get("X-Tree-Frontier"); f != "" {
		frontier = strings.Split(f, ",")
	}
	require.Len(t, frontier, bits.OnesCount64(from))
	leaves := make([][]byte, len(recs))
	for i, rec := range recs {
		var mk struct {
			Redacted bool   `json:"__cilock_redacted"`
			Leaf     string `json:"leaf"`
		}
		if json.Unmarshal(rec, &mk) == nil && mk.Redacted {
			leaves[i], _ = hex.DecodeString(mk.Leaf)
			continue
		}
		l := sessionupload.Leaf(salt, rec)
		leaves[i] = l[:]
	}
	require.Equal(t, r.Header.Get("X-Tree-Root"), foldRoot(t, frontier, from, leaves), "frontier and segment do not recompute the signed root")

	sha := r.Header.Get("X-Segment-Sha256")
	epoch, _ := strconv.ParseUint(m[2], 10, 64)
	if prev, ok := d.stored[[3]uint64{epoch, from, to}]; ok {
		if prev == sha {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusConflict)
		return
	}
	for k := range d.stored {
		if k[0] == epoch && from < k[2] && k[1] < to {
			w.WriteHeader(http.StatusConflict)
			return
		}
	}
	d.stored[[3]uint64{epoch, from, to}] = sha
	d.got = append(d.got, recs...)
	w.WriteHeader(http.StatusCreated)
}

// answer sets the status the door answers with first; 0 runs the contract.
func (d *segmentDoor) answer(status int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.status = status
}

// seenIn is the digest stored for [from, to) of epoch.
func (d *segmentDoor) seenIn(epoch int, from, to uint64) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stored[[3]uint64{uint64(epoch), from, to}] //nolint:gosec // test epochs
}

// seen is the digest stored for [from, to) of epoch 0, the records stored,
// and the PUTs.
func (d *segmentDoor) seen(from, to uint64) (string, [][]byte, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stored[[3]uint64{0, from, to}], append([][]byte(nil), d.got...), d.puts
}

// foldRoot is judge-api/pkg/agentsessions Extend: the compact range of
// [0, from), largest subtree first, then each leaf, folded to the root.
func foldRoot(t *testing.T, frontier []string, from uint64, leaves [][]byte) string {
	type node struct {
		size uint64
		hash []byte
	}
	inner := func(l, r []byte) []byte {
		s := sha256.Sum256(append(append([]byte{1}, l...), r...))
		return s[:]
	}
	var stack []node
	rest := from
	for _, f := range frontier {
		h, err := hex.DecodeString(f)
		require.NoError(t, err)
		size := uint64(1) << (63 - bits.LeadingZeros64(rest))
		stack = append(stack, node{size, h})
		rest -= size
	}
	for _, l := range leaves {
		stack = append(stack, node{1, l})
		for len(stack) >= 2 && stack[len(stack)-1].size == stack[len(stack)-2].size {
			a, b := stack[len(stack)-2], stack[len(stack)-1]
			stack = append(stack[:len(stack)-2], node{a.size * 2, inner(a.hash, b.hash)})
		}
	}
	acc := stack[len(stack)-1].hash
	for i := len(stack) - 2; i >= 0; i-- {
		acc = inner(stack[i].hash, acc)
	}
	return hex.EncodeToString(acc)
}

// TestCheckpointSegmentsReachTheUploadDoor walks a session through the
// upload rules: each written checkpoint names [acknowledged, head) and sends
// it after the write; a secret goes as a marker; a checkpoint whose
// collection was never written sends nothing, and the next one covers its
// records; a segment the platform does not acknowledge stops the session's
// uploads.
func TestCheckpointSegmentsReachTheUploadDoor(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	door := &segmentDoor{t: t, stored: map[[3]uint64]string{}, capture: "on"}
	srv := httptest.NewServer(door)
	t.Cleanup(srv.Close)
	prevBearer, prevClient := admittedHeadBearer, segmentClient
	admittedHeadBearer = func(string) (string, error) { return "tok", nil }
	segmentClient = srv.Client()
	t.Cleanup(func() { admittedHeadBearer, segmentClient = prevBearer, prevClient })
	startAt(t, srv.URL)
	up := func() *sessionUploader { return &sessionUploader{platform: srv.URL, repository: "github.com/acme/app"} }

	step := func(line string, outcome collectionOutcome, status int) *agentsession.Segment {
		t.Helper()
		if line != "" {
			appendLine(t, path, line+"\n")
		}
		p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, up)
		require.NoError(t, err)
		door.answer(status)
		p.resolve(outcome)
		door.answer(0)
		return p.cp.Segment
	}
	requireSeg := func(seg *agentsession.Segment, from, to uint64) {
		t.Helper()
		require.NotNil(t, seg)
		require.Equal(t, [2]uint64{from, to}, [2]uint64{seg.From, seg.To})
		sha, _, _ := door.seen(from, to)
		require.Equal(t, sha, seg.SHA256, "the predicate does not name the stored object")
	}

	requireSeg(step("", collectionWritten, 0), 0, 2)
	leaked := "ghp_" + strings.Repeat("aB3dE5gH7jK9mN1pQ2sT4vW6yZ8", 2)[:36]
	requireSeg(step(`{"tool":"`+leaked+`"}`, collectionWritten, 0), 2, 3)
	_, got, _ := door.seen(0, 0)
	require.NotContains(t, string(got[2]), leaked)
	require.Contains(t, string(got[2]), `"reason":"secret-scan"`)

	_, _, puts := door.seen(0, 0)
	unwritten := step(`{"n":4}`, collectionUnwritten, 0)
	_, _, after := door.seen(0, 0)
	require.Equal(t, puts, after, "a segment was sent for a collection never written")
	require.Equal(t, uint64(3), unwritten.From)
	requireSeg(step(`{"n":5}`, collectionWritten, 0), 3, 5)

	require.Nil(t, step("", collectionWritten, 0), "a checkpoint with no new records named a segment")
	owed := step(`{"n":6}`, collectionWritten, http.StatusServiceUnavailable)
	require.Equal(t, [2]uint64{5, 6}, [2]uint64{owed.From, owed.To})
	require.Nil(t, step(`{"n":7}`, collectionWritten, 0), "a new segment was named while one is owed")
	resent, _, _ := door.seen(5, 6)
	require.Equal(t, owed.SHA256, resent, "the owed segment was not sent again byte for byte")
	requireSeg(step(`{"n":8}`, collectionWritten, 0), 6, 8)
	_, got, _ = door.seen(0, 0)
	require.Len(t, got, 8, "records stored")
}

// TestAnUnansweredSegmentStopsAfterFiveSends: a segment that gets no answer
// is sent at most five times, with a backoff counted in actions, and then the
// session stops; nothing new is named meanwhile.
func TestAnUnansweredSegmentStopsAfterFiveSends(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	for i := range 20 {
		seg := tp.step(uploaderTo(tp.srvA, app), fmt.Sprintf(`{"n":%d}`, i), http.StatusServiceUnavailable)
		if i > 0 {
			require.Nil(t, seg, "a new segment was named while one is owed")
		}
	}
	_, got, puts := tp.doorA.seen(0, 0)
	require.Empty(t, got)
	require.Equal(t, 5, puts, "the owed segment was not sent exactly five times")
}

// TestAnOwedSegmentSurvivesATranscriptRewrite: a segment that got no answer
// stays owed under its own epoch when the harness rewrites its transcript, and
// is sent byte for byte before anything of the new epoch is named.
func TestAnOwedSegmentSurvivesATranscriptRewrite(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	owed := tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, http.StatusServiceUnavailable)
	require.NotNil(t, owed)
	path := filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl")
	require.NoError(t, os.WriteFile(path, []byte("{\"rewritten\":1}\n"), 0o600))
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, uploaderTo(tp.srvA, app))
	require.NoError(t, err)
	require.Equal(t, owed.From, uint64(0))
	require.NotEqual(t, 0, p.cp.Epoch, "the rewrite did not start a new epoch")
	require.Nil(t, p.cp.Segment, "a new-epoch segment was named while the old one is owed")
	p.resolve(collectionWritten)
	sha, _, _ := tp.doorA.seen(owed.From, owed.To)
	require.Equal(t, owed.SHA256, sha, "the old epoch's segment was not sent byte for byte")
	next := tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0)
	require.NotNil(t, next)
	require.Equal(t, uint64(0), next.From, "the new epoch did not start its chain at record 0")
	require.Equal(t, next.SHA256, tp.doorA.seenIn(p.cp.Epoch, next.From, next.To), "the new epoch's segment was not stored")
}

// failSaves makes every upload-state write that fail selects fail, until the
// returned switch is turned off.
func failSaves(t *testing.T, fail func(sessionupload.State) bool) *bool {
	t.Helper()
	prev, on := saveState, true
	saveState = func(path string, s sessionupload.State) error {
		if on && fail(s) {
			return errors.New("disk quota exceeded")
		}
		return prev(path, s)
	}
	t.Cleanup(func() { saveState = prev })
	return &on
}

// rewriteTranscript replaces the session's transcript, so the next sync
// starts a new epoch.
func rewriteTranscript(t *testing.T) {
	t.Helper()
	path := filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl")
	require.NoError(t, os.WriteFile(path, []byte("{\"rewritten\":1}\n"), 0o600))
}

// TestASegmentThatCannotBeStagedIsNotNamed: the segment's exact bytes are
// written to disk before the checkpoint names them; when that write fails the
// checkpoint names no segment and nothing is sent.
func TestASegmentThatCannotBeStagedIsNotNamed(t *testing.T) {
	tp := newTwoPlatforms(t)
	failSaves(t, func(sessionupload.State) bool { return true })
	require.Nil(t, tp.step(uploaderTo(tp.srvA, "github.com/acme/app"), `{"n":3}`, 0), "a segment that could not be staged was named")
	_, _, puts := tp.doorA.seen(0, 0)
	require.Zero(t, puts)
}

// TestAnUnwrittenCheckpointsSegmentIsNeverSent: a checkpoint whose
// collection was not written settles its staged segment as dropped, even when
// that write fails: the next action reads the session's record, finds no
// signed checkpoint at the staged head, and names a new segment instead.
func TestAnUnwrittenCheckpointsSegmentIsNeverSent(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	path := filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl")
	appendLine(t, path, `{"n":3}`+"\n")
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, uploaderTo(tp.srvA, app))
	require.NoError(t, err)
	dropped := p.cp.Segment
	require.NotNil(t, dropped)
	on := failSaves(t, func(s sessionupload.State) bool { return s.Staged == nil })
	p.resolve(collectionUnwritten)
	*on = false
	next := tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0)
	require.NotNil(t, next)
	require.Equal(t, [2]uint64{dropped.From, dropped.To + 1}, [2]uint64{next.From, next.To})
	require.Equal(t, next.SHA256, tp.doorA.seenIn(p.cp.Epoch, next.From, next.To))
	require.Empty(t, tp.doorA.seenIn(p.cp.Epoch, dropped.From, dropped.To), "an unwritten checkpoint's segment was sent")
}

// TestAnUnknownOutcomeKeepsItsSegmentForTheNextEpoch: a collection whose
// write failed may still have been stored, so its staged segment is kept; the
// next action starts a new epoch and sends it, byte for byte, under its own.
func TestAnUnknownOutcomeKeepsItsSegmentForTheNextEpoch(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	path := filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl")
	appendLine(t, path, `{"n":3}`+"\n")
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, uploaderTo(tp.srvA, app))
	require.NoError(t, err)
	named := p.cp.Segment
	require.NotNil(t, named)
	p.resolve(collectionUnknown)
	_, _, puts := tp.doorA.seen(0, 0)
	require.Zero(t, puts, "a segment was sent before its collection's outcome was known")
	next, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, uploaderTo(tp.srvA, app))
	require.NoError(t, err)
	require.NotEqual(t, p.cp.Epoch, next.cp.Epoch, "an unknown outcome did not start a new epoch")
	next.resolve(collectionWritten)
	require.Equal(t, named.SHA256, tp.doorA.seenIn(p.cp.Epoch, named.From, named.To), "the segment of a collection that may be stored was lost")
}

// TestASettlementThatCannotBeSavedCarriesNoCheckpoint: an action that settles
// a staged segment as owed and cannot save that carries no session
// checkpoint, so no newer signed head replaces the record that decides it;
// once the disk recovers, the segment is sent.
func TestASettlementThatCannotBeSavedCarriesNoCheckpoint(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	on := failSaves(t, func(s sessionupload.State) bool { return s.Owed != nil })
	named := tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, http.StatusServiceUnavailable)
	require.NotNil(t, named)
	path := filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl")
	appendLine(t, path, `{"n":4}`+"\n")
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, uploaderTo(tp.srvA, app))
	if err == nil {
		p.resolve(collectionWritten)
	}
	require.Error(t, err, "an action whose settlement could not be saved carried a checkpoint")
	*on = false
	tp.step(uploaderTo(tp.srvA, app), `{"n":5}`, 0)
	require.Equal(t, named.SHA256, tp.doorA.seenIn(0, named.From, named.To), "the written checkpoint's segment was dropped")
}

// TestAnOwedSegmentGoesOnlyToItsPlatform: a segment owed to platform A is
// never sent by an action against platform B, whatever the upload state read
// before deliver; the session is withheld.
func TestAnOwedSegmentGoesOnlyToItsPlatform(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	named := tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, http.StatusServiceUnavailable)
	require.NotNil(t, named)
	st, err := agentSessionStore(sessionTestPrincipal)
	require.NoError(t, err)
	uploaderTo(tp.srvB, app)().deliver(st, sessionTestHarness, 0, nil, collectionWritten)
	_, _, putsB := tp.doorB.seen(0, 0)
	require.Zero(t, putsB, "a segment owed to one platform was sent to another")
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0))
	_, _, putsA := tp.doorA.seen(0, 0)
	require.Equal(t, 1, putsA, "the session was not withheld")
}

// TestAForeignActionThatCannotMarkStillWithholds: another agent's action in a
// store that can create no file (out of inodes) still withholds the session,
// and the owner's next action after the store recovers uploads nothing.
func TestAForeignActionThatCannotMarkStillWithholds(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	require.NotNil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, 0))
	st, err := agentSessionStore(sessionTestPrincipal)
	require.NoError(t, err)
	prev := createMarker
	createMarker = func(string) (*os.File, error) { return nil, errors.New("no space left on device") }
	t.Cleanup(func() { createMarker = prev })
	other := "spiffe://cilock.test/tenant/00000000-0000-4000-8000-000000000009/agent/00000000-0000-4000-8000-00000000000a"
	_, err = buildSessionCheckpoint(context.Background(), other, actionRun, nil, uploaderTo(tp.srvA, app))
	require.ErrorIs(t, err, agentevent.ErrOtherAgent)
	createMarker = prev
	require.NoFileExists(t, foreignPath(st, sessionTestHarness))
	got, err := os.ReadFile(uploadStatePath(st, sessionTestHarness))
	require.NoError(t, err)
	require.Equal(t, string(withheldState), string(got), "the upload state was not withheld in place")
	_, _, before := tp.doorA.seen(0, 0)
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0), "records of another agent's action were named")
	_, _, after := tp.doorA.seen(0, 0)
	require.Equal(t, before, after)
}

// TestAnOfflineActionSettlesAStagedSegment: an offline action settles a
// staged segment before it signs a newer head, so the written checkpoint's
// segment is still sent at the next online action.
func TestAnOfflineActionSettlesAStagedSegment(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	on := failSaves(t, func(s sessionupload.State) bool { return s.Owed != nil })
	named := tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, http.StatusServiceUnavailable)
	require.NotNil(t, named)
	*on = false
	require.Nil(t, tp.step(func() *sessionUploader { return &sessionUploader{} }, `{"n":4}`, 0))
	tp.step(uploaderTo(tp.srvA, app), `{"n":5}`, 0)
	require.Equal(t, named.SHA256, tp.doorA.seenIn(0, named.From, named.To), "an offline action's newer head dropped the written checkpoint's segment")
}

// TestAnUnreadableStateAtObserveStillWithholds: an action that cannot read
// the upload state cannot check its platform, so it marks the session, and
// once the state is readable again the owner's next action uploads nothing.
// The action names the session's own platform: only the read error marks it.
func TestAnUnreadableStateAtObserveStillWithholds(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	require.NotNil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, 0))
	st, err := agentSessionStore(sessionTestPrincipal)
	require.NoError(t, err)
	prev := loadUploadState
	loadUploadState = func(string) (sessionupload.State, error) {
		return sessionupload.State{}, errors.New("input/output error")
	}
	t.Cleanup(func() { loadUploadState = prev })
	appendLine(t, filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl"), "{\"n\":4}\n")
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, uploaderTo(tp.srvA, app))
	loadUploadState = prev
	if err == nil {
		p.resolve(collectionWritten)
	}
	require.FileExists(t, foreignPath(st, sessionTestHarness), "an unreadable state did not mark the session")
	_, _, before := tp.doorA.seen(0, 0)
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":5}`, 0), "records after an unchecked action were named")
	_, _, after := tp.doorA.seen(0, 0)
	require.Equal(t, before, after)
}

// TestAnUnwrittenPushAtASignedHeadIsNotSent: a run signs head H naming no
// segment; a push at the same H stages [0, H) against the platform's admitted
// head and its collection is not written, and dropping the staged segment
// cannot be saved. The signed checkpoint at H names no segment, so the staged
// one is dropped, never sent.
func TestAnUnwrittenPushAtASignedHeadIsNotSent(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	require.Nil(t, tp.step(uploaderTo(tp.srvA, ""), `{"n":3}`, 0))
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionPush,
		func(context.Context, string, int) (*agentevent.Head, uint64, error) { return nil, 0, nil },
		uploaderTo(tp.srvA, app))
	require.NoError(t, err)
	staged := p.cp.Segment
	require.NotNil(t, staged, "the push named no segment")
	on := failSaves(t, func(s sessionupload.State) bool { return s.Staged == nil })
	p.resolve(collectionUnwritten)
	*on = false
	tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0)
	require.Empty(t, tp.doorA.seenIn(p.cp.Epoch, staged.From, staged.To), "an unwritten push's segment was sent")
}

// TestAnotherPlatformIsMarkedBeforeTheRepositoryLookup: an action against
// platform B marks the session before it looks up its repository (git, which
// may stall), so a concurrent action against A in that window names none of
// B's records.
func TestAnotherPlatformIsMarkedBeforeTheRepositoryLookup(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	require.NotNil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, 0))
	looking, release := make(chan struct{}), make(chan struct{})
	prev := originRepository
	originRepository = func(string) (string, error) {
		close(looking)
		<-release
		return app, nil
	}
	t.Cleanup(func() { originRepository = prev })
	appendLine(t, filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl"), "{\"b\":1}\n")
	done := make(chan struct{})
	go func() {
		defer close(done)
		p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, func() *sessionUploader { return newSessionUploader(optionsFor(tp.srvB.URL, false)) })
		if err == nil {
			p.resolve(collectionUnwritten)
		}
	}()
	<-looking
	_, _, before := tp.doorA.seen(0, 0)
	named := tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0)
	close(release)
	<-done
	require.Nil(t, named, "records of an action against another platform were named")
	_, _, after := tp.doorA.seen(0, 0)
	require.Equal(t, before, after)
}

// TestABacklogOverTheCapIsNeverRead: a backlog whose bytes are over the
// platform's cap withholds the session for good before any record is read,
// so no later action reads it again.
func TestABacklogOverTheCapIsNeverRead(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	reads := 0
	prev := readRecords
	readRecords = func(path string, salt []byte, leaves []agentevent.Hash, from, to uint64) ([][]byte, error) {
		reads++
		return prev(path, salt, leaves, from, to)
	}
	t.Cleanup(func() { readRecords = prev })
	big := `{"big":"` + strings.Repeat("a", sessionupload.MaxObjectBytes) + `"}`
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), big, 0), "a backlog over the cap was named")
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0), "the session was not withheld")
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":5}`, 0), "the session was not withheld")
	require.Zero(t, reads, "a backlog over the cap was read")
	_, _, puts := tp.doorA.seen(0, 0)
	require.Zero(t, puts)
}

// TestCaptureOffOrUnreadableNeverReadsRecords: a session whose capture reads
// off, or cannot be read, reads no record.
func TestCaptureOffOrUnreadableNeverReadsRecords(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer func(d *segmentDoor)
	}{
		{"off", func(d *segmentDoor) { d.capture = "off" }},
		{"unreadable", func(d *segmentDoor) { d.capture = "maybe" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTwoPlatforms(t)
			reads := 0
			prev := readRecords
			readRecords = func(path string, salt []byte, leaves []agentevent.Hash, from, to uint64) ([][]byte, error) {
				reads++
				return prev(path, salt, leaves, from, to)
			}
			t.Cleanup(func() { readRecords = prev })
			tp.doorA.mu.Lock()
			tc.answer(tp.doorA)
			tp.doorA.mu.Unlock()
			st, err := agentSessionStore(sessionTestPrincipal)
			require.NoError(t, err)
			_ = os.Remove(filepath.Join(st.Dir, "capture.json")) // the start's answer, if kept
			require.Nil(t, tp.step(uploaderTo(tp.srvA, "github.com/acme/app"), `{"n":3}`, 0))
			require.Zero(t, reads)
		})
	}
}

// TestAnOwedSegmentIsRetriedBeforeTheBacklogCap: a segment that got no
// answer is retried byte for byte before the backlog cap applies, so the
// records logged after it never cost the written checkpoint its segment.
func TestAnOwedSegmentIsRetriedBeforeTheBacklogCap(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	five := `{"a":"` + strings.Repeat("a", 5<<20) + `"}`
	owed := tp.step(uploaderTo(tp.srvA, app), five, http.StatusServiceUnavailable)
	require.NotNil(t, owed)
	four := `{"b":"` + strings.Repeat("b", 4<<20) + `"}`
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), four, 0), "a new segment was named while one is owed")
	require.Equal(t, owed.SHA256, tp.doorA.seenIn(0, owed.From, owed.To), "the owed segment was not retried")
	next := tp.step(uploaderTo(tp.srvA, app), `{"n":5}`, 0)
	require.NotNil(t, next, "the session stopped after the owed segment was acknowledged")
	require.Equal(t, owed.To, next.From)
}

// TestAWrittenSegmentSurvivesAFailedSaveAndARewrite: a written checkpoint's
// segment that got no answer, and whose owed record could not be saved, is
// still sent byte for byte after the harness rewrites its transcript, from the
// bytes staged before the checkpoint named them.
func TestAWrittenSegmentSurvivesAFailedSaveAndARewrite(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	on := failSaves(t, func(s sessionupload.State) bool { return s.Owed != nil })
	named := tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, http.StatusServiceUnavailable)
	require.NotNil(t, named)
	*on = false
	rewriteTranscript(t)
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, uploaderTo(tp.srvA, app))
	require.NoError(t, err)
	require.NotEqual(t, 0, p.cp.Epoch, "the rewrite did not start a new epoch")
	require.Nil(t, p.cp.Segment, "a new-epoch segment was named while the old one is owed")
	p.resolve(collectionWritten)
	require.Equal(t, named.SHA256, tp.doorA.seenIn(0, named.From, named.To), "the written checkpoint's segment was lost")
}

// TestAConflictIsNeverRetried: 409 is an answer, so the session stops at once.
func TestAConflictIsNeverRetried(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	require.NotNil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, http.StatusConflict))
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0))
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":5}`, 0))
	_, _, puts := tp.doorA.seen(0, 0)
	require.Equal(t, 1, puts, "a 409 was sent again")
}

// TestARefusedSegmentStopsTheSession: a refusal (413) is not an
// acknowledgment, so nothing more is named or sent.
func TestARefusedSegmentStopsTheSession(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	require.NotNil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, http.StatusRequestEntityTooLarge))
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0))
	_, got, _ := tp.doorA.seen(0, 0)
	require.Empty(t, got)
}

// TestCaptureOffAtTheDoorStopsTheSession: a 403 withholds the session, so the
// records logged while capture was off are never sent once it is back on.
func TestCaptureOffAtTheDoorStopsTheSession(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	require.NotNil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, http.StatusForbidden))
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0), "records logged during an opt-out were named once capture was back on")
	_, got, _ := tp.doorA.seen(0, 0)
	require.Empty(t, got)
}

func optionsFor(platform string, offline bool) options.RunOptions {
	return options.RunOptions{PlatformURL: platform, Offline: offline}
}

func TestAnOfflineOrUnhostedActionNamesNoDestination(t *testing.T) {
	prev := originRepository
	t.Cleanup(func() { originRepository = prev })
	originRepository = func(string) (string, error) { return "github.com/acme/app", nil }
	newSessionUploader := func(ro options.RunOptions) *sessionUploader {
		u := newSessionUploader(ro)
		require.Empty(t, u.repository, "the repository was looked up before the platform check")
		u.lookupRepository()
		return u
	}
	require.Equal(t, &sessionUploader{repository: "github.com/acme/app"}, newSessionUploader(optionsFor("", true)), "an offline action names a platform")
	require.Equal(t, &sessionUploader{repository: "github.com/acme/app"}, newSessionUploader(optionsFor("http://platform.example", false)), "a cleartext platform is named")
	require.Equal(t, &sessionUploader{platform: "https://platform.example", repository: "github.com/acme/app"}, newSessionUploader(optionsFor("https://platform.example", false)))
	originRepository = func(string) (string, error) { return "", fmt.Errorf("no origin") }
	require.Equal(t, &sessionUploader{platform: "https://platform.example"}, newSessionUploader(optionsFor("https://platform.example", false)), "an action outside a GitHub repository names one")

	originRepository = func(dir string) (string, error) {
		if dir == "/elsewhere" {
			return "github.com/acme/other", nil
		}
		return "github.com/acme/app", nil
	}
	ro := optionsFor("https://platform.example", false)
	ro.WorkingDir = "/elsewhere"
	require.Equal(t, &sessionUploader{platform: "https://platform.example", repository: "github.com/acme/other"}, newSessionUploader(ro), "the repository is not the working directory's")
}

// TestWorktreesOfOneRepositoryAreOneRepository: every worktree and every
// spelling of one origin names the same repository, so moving between them
// never withholds a session.
func TestWorktreesOfOneRepositoryAreOneRepository(t *testing.T) {
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "commit.gpgsign=false"}, args...)...) // #nosec G204 -- test git
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
	main := t.TempDir()
	git(main, "init", "-q")
	git(main, "remote", "add", "origin", "https://github.com/Acme/App.git")
	git(main, "commit", "-q", "--allow-empty", "-m", "c")
	wt := filepath.Join(t.TempDir(), "wt")
	git(main, "worktree", "add", "-q", "-b", "other", wt)
	clone := t.TempDir()
	git(clone, "init", "-q")
	git(clone, "remote", "add", "origin", "git@github.com:acme/app")
	for _, dir := range []string{main, wt, filepath.Join(wt, "."), clone} {
		got, err := originRepository(dir)
		require.NoError(t, err, dir)
		require.Equal(t, "github.com/acme/app", got, dir)
	}

	// An origin carrying a token names its repository, never the token, as
	// the platform's remoteRepository does; one that names no GitHub
	// repository errs, and the error never quotes it.
	tokened := t.TempDir()
	git(tokened, "init", "-q")
	git(tokened, "remote", "add", "origin", "https://x-access-token:"+"tok"+"en-s2u-25177@github.com/acme/app.git")
	got, err := originRepository(tokened)
	require.NoError(t, err)
	require.Equal(t, "github.com/acme/app", got)
	git(tokened, "remote", "set-url", "origin", "https://x-access-token:"+"tok"+"en-s2u-25177@git.example.com/acme/app.git")
	_, err = originRepository(tokened)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "en-s2u-25177")
}

// twoPlatforms is a live session and two upload doors, A and B. step appends
// line, checkpoints against up, and resolves written with A answering status
// first (0: the contract).
type twoPlatforms struct {
	doorA, doorB *segmentDoor
	srvA, srvB   *httptest.Server
	step         func(up func() *sessionUploader, line string, status int) *agentsession.Segment
}

func newTwoPlatforms(t *testing.T) twoPlatforms {
	t.Helper()
	path := sessionEnv(t, sessionTestPrincipal)
	tp := twoPlatforms{doorA: &segmentDoor{t: t, stored: map[[3]uint64]string{}, capture: "on"}, doorB: &segmentDoor{t: t, stored: map[[3]uint64]string{}, capture: "on"}}
	tp.srvA, tp.srvB = httptest.NewServer(tp.doorA), httptest.NewServer(tp.doorB)
	t.Cleanup(tp.srvA.Close)
	t.Cleanup(tp.srvB.Close)
	prevBearer, prevClient := admittedHeadBearer, segmentClient
	admittedHeadBearer = func(string) (string, error) { return "tok", nil }
	segmentClient = tp.srvA.Client()
	t.Cleanup(func() { admittedHeadBearer, segmentClient = prevBearer, prevClient })
	startAt(t, tp.srvA.URL)
	tp.step = func(up func() *sessionUploader, line string, status int) *agentsession.Segment {
		t.Helper()
		appendLine(t, path, line+"\n")
		p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, up)
		require.NoError(t, err)
		tp.doorA.answer(status)
		p.resolve(collectionWritten)
		tp.doorA.answer(0)
		return p.cp.Segment
	}
	return tp
}

func uploaderTo(srv *httptest.Server, repo string) func() *sessionUploader {
	return func() *sessionUploader { return &sessionUploader{platform: srv.URL, repository: repo} }
}

// TestASessionsSegmentsGoToOnePlatform: an action against another platform
// withholds the session, and nothing goes anywhere after.
func TestASessionsSegmentsGoToOnePlatform(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	require.NotNil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, 0))
	_, _, putsA := tp.doorA.seen(0, 0)
	require.Nil(t, tp.step(uploaderTo(tp.srvB, app), `{"n":4}`, 0), "a segment was named for a second platform")
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":5}`, 0))
	_, _, putsB := tp.doorB.seen(0, 0)
	_, _, after := tp.doorA.seen(0, 0)
	require.Zero(t, putsB, "a segment was sent to a second platform")
	require.Equal(t, putsA, after, "a withheld session sent a segment")
}

// TestAnActionOutsideARepositoryUploadsNothing: an action outside any GitHub
// repository names and sends nothing, and the next action in one covers its
// records.
func TestAnActionOutsideARepositoryUploadsNothing(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	first := tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, 0)
	require.NotNil(t, first)
	_, _, puts := tp.doorA.seen(0, 0)
	require.Nil(t, tp.step(uploaderTo(tp.srvA, ""), `{"n":4}`, 0))
	_, _, after := tp.doorA.seen(0, 0)
	require.Equal(t, puts, after, "an action outside a repository sent a segment")
	next := tp.step(uploaderTo(tp.srvA, app), `{"n":5}`, 0)
	require.NotNil(t, next)
	require.Equal(t, [2]uint64{first.To, 5}, [2]uint64{next.From, next.To})
}

// TestARedirectIsNoAnswer: a PUT answered with a redirect to a page that
// answers 200 is not stored; the client does not follow it.
func TestARedirectIsNoAnswer(t *testing.T) {
	gets := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			gets++
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	prevBearer, prevClient := admittedHeadBearer, segmentClient
	admittedHeadBearer = func(string) (string, error) { return "tok", nil }
	segmentClient = srv.Client()
	t.Cleanup(func() { admittedHeadBearer, segmentClient = prevBearer, prevClient })
	u := &sessionUploader{platform: srv.URL, repository: "github.com/acme/app"}
	require.Equal(t, sessionupload.Retry, u.send(context.Background(), "tok", &sessionupload.Request{Session: "s", From: 0, To: 1, Object: []byte("x"), CaptureRevision: new(int64)}))
	require.Zero(t, gets, "the redirect was followed")
}

// TestCaptureOffUploadsNothingAndTheAnswerIsKept: with capture off no
// segment is named or sent, and the answer is read once for several
// checkpoints; an answer that cannot be read names no segment either.
func TestCaptureOffUploadsNothingAndTheAnswerIsKept(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	door := &segmentDoor{t: t, stored: map[[3]uint64]string{}, capture: "off"}
	srv := httptest.NewServer(door)
	t.Cleanup(srv.Close)
	prevBearer, prevClient := admittedHeadBearer, segmentClient
	admittedHeadBearer = func(string) (string, error) { return "tok", nil }
	segmentClient = srv.Client()
	t.Cleanup(func() { admittedHeadBearer, segmentClient = prevBearer, prevClient })
	startAt(t, srv.URL)
	up := func() *sessionUploader { return &sessionUploader{platform: srv.URL, repository: "github.com/acme/app"} }
	checkpoint := func(line string) *agentsession.Segment {
		t.Helper()
		appendLine(t, path, line+"\n")
		p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, up)
		require.NoError(t, err)
		p.resolve(collectionWritten)
		return p.cp.Segment
	}
	for i := range 3 {
		require.Nil(t, checkpoint(fmt.Sprintf(`{"n":%d}`, i)), "a segment was named with capture off")
	}
	door.mu.Lock()
	reads, puts := door.captureReads, door.puts
	door.capture = "on"
	door.mu.Unlock()
	require.Equal(t, 1, reads, "a withheld session read the capture setting again")
	require.Equal(t, 0, puts, "a segment was sent with capture off")
	require.Nil(t, checkpoint(`{"n":9}`), "records logged during an opt-out were named once capture was back on")
}

// TestAnUnreadableCaptureSettingUploadsNothingAndIsNotKept: an answer that
// cannot be read names no segment and is not kept; the next readable "on"
// names the records.
func TestAnUnreadableCaptureSettingUploadsNothingAndIsNotKept(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	tp.doorA.mu.Lock()
	tp.doorA.capture = "unknown"
	tp.doorA.mu.Unlock()
	forgetCapture(t)
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, 0), "an answer that cannot be read was taken as on")
	tp.doorA.mu.Lock()
	tp.doorA.capture = "on"
	tp.doorA.mu.Unlock()
	seg := tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0)
	require.NotNil(t, seg, "an unreadable answer was kept")
	require.Equal(t, [2]uint64{0, 4}, [2]uint64{seg.From, seg.To})
}

// TestAFailedCaptureReadBeforeThePutSendsTheRecordsNextTime: a capture read
// that fails before the PUT sends nothing, and the written checkpoint's
// segment stays owed and goes byte for byte at the next action.
func TestAFailedCaptureReadBeforeThePutSendsTheRecordsNextTime(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	appendLine(t, filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl"), "{\"n\":3}\n")
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, uploaderTo(tp.srvA, app))
	require.NoError(t, err)
	require.NotNil(t, p.cp.Segment)
	tp.doorA.mu.Lock()
	tp.doorA.capture = "unknown"
	tp.doorA.mu.Unlock()
	p.resolve(collectionWritten)
	_, _, puts := tp.doorA.seen(0, 0)
	require.Zero(t, puts, "a segment was sent without a capture answer")
	tp.doorA.mu.Lock()
	tp.doorA.capture = "on"
	tp.doorA.mu.Unlock()
	named := p.cp.Segment
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0), "a new segment was named while one is owed")
	sha, _, _ := tp.doorA.seen(named.From, named.To)
	require.Equal(t, named.SHA256, sha, "the written checkpoint's segment was not sent byte for byte")
}

// TestAFailedPushToAnotherPlatformWithholds: a push to another platform whose
// admitted head cannot be read builds no record, and still withholds the
// session before its records could ride a later segment.
func TestAFailedPushToAnotherPlatformWithholds(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	require.NotNil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, 0))
	appendLine(t, filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl"), "{\"n\":4}\n")
	_, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionPush,
		func(context.Context, string, int) (*agentevent.Head, uint64, error) { return nil, 0, errors.New("503") },
		uploaderTo(tp.srvB, app))
	require.Error(t, err)
	_, _, before := tp.doorA.seen(0, 0)
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":5}`, 0), "records of a push to another platform were named")
	_, _, after := tp.doorA.seen(0, 0)
	require.Equal(t, before, after)
}

// TestAnActionAgainstAnotherPlatformWithAnUnreadableTranscriptWithholds: the
// platform is checked before the transcript is read, so an action against
// another platform that fails on the transcript still withholds the session.
func TestAnActionAgainstAnotherPlatformWithAnUnreadableTranscriptWithholds(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	require.NotNil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, 0))
	path := filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl")
	kept, err := os.ReadFile(path) // #nosec G304 -- test temp file
	require.NoError(t, err)
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Mkdir(path, 0o700))
	_, err = buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, uploaderTo(tp.srvB, app))
	require.Error(t, err, "a checkpoint was taken over a transcript that is a directory")
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.WriteFile(path, kept, 0o600))
	_, _, before := tp.doorA.seen(0, 0)
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0), "records of an action against another platform were named")
	_, _, after := tp.doorA.seen(0, 0)
	require.Equal(t, before, after)
}

// TestAForeignActionDuringTheCaptureReadStopsTheUpload: an action against
// another platform that marks the session while the pre-PUT capture read is
// in flight stops the PUT.
func TestAForeignActionDuringTheCaptureReadStopsTheUpload(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	appendLine(t, filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl"), "{\"n\":3}\n")
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, uploaderTo(tp.srvA, app))
	require.NoError(t, err)
	require.NotNil(t, p.cp.Segment)
	st, err := agentSessionStore(sessionTestPrincipal)
	require.NoError(t, err)
	tp.doorA.mu.Lock()
	tp.doorA.duringRead = func() { markForeign(st, sessionTestHarness) }
	tp.doorA.mu.Unlock()
	p.resolve(collectionWritten)
	_, got, _ := tp.doorA.seen(0, 0)
	require.Empty(t, got, "a segment was sent after a foreign action marked the session")
}

// TestAForeignActionDuringTheExchangeStopsTheUpload: a marker created while
// the PUT's bearer exchange is in flight stops the PUT.
func TestAForeignActionDuringTheExchangeStopsTheUpload(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	appendLine(t, filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl"), "{\"n\":3}\n")
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, uploaderTo(tp.srvA, app))
	require.NoError(t, err)
	require.NotNil(t, p.cp.Segment)
	st, err := agentSessionStore(sessionTestPrincipal)
	require.NoError(t, err)
	calls := 0 // the capture read gets one; the PUT's exchange marks the session
	admittedHeadBearer = func(string) (string, error) {
		calls++
		if calls == 2 {
			markForeign(st, sessionTestHarness)
		}
		return "tok", nil
	}
	p.resolve(collectionWritten)
	_, got, _ := tp.doorA.seen(0, 0)
	require.Empty(t, got, "a segment was sent after a foreign action marked the session")
}

// TestAStaleKeptAnswerNeverWithholds: a kept "off" (another session's delayed
// read) is checked with the platform before it withholds anything.
func TestAStaleKeptAnswerNeverWithholds(t *testing.T) {
	tp := newTwoPlatforms(t)
	st, err := agentSessionStore(sessionTestPrincipal)
	require.NoError(t, err)
	old := int64(7)
	cache := sessionupload.CaptureCache{Path: filepath.Join(st.Dir, "capture.json")}
	require.NoError(t, cache.Remember(tp.srvA.URL+" "+st.Agent, sessionupload.Capture{On: false, Revision: &old}))
	seg := tp.step(uploaderTo(tp.srvA, "github.com/acme/app"), `{"n":3}`, 0)
	require.NotNil(t, seg, "a kept answer withheld the session")
}

// TestNoBearerSendsNothingAndKeepsTheSession: a bearer that cannot be had
// sends nothing; the written checkpoint's segment stays owed and goes byte for
// byte at the next action.
func TestNoBearerSendsNothingAndKeepsTheSession(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	appendLine(t, filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl"), "{\"n\":3}\n")
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, uploaderTo(tp.srvA, app))
	require.NoError(t, err)
	require.NotNil(t, p.cp.Segment)
	calls := 0 // the capture read gets one; the PUT's exchange fails
	admittedHeadBearer = func(string) (string, error) {
		calls++
		if calls == 2 {
			return "", errors.New("exchange down")
		}
		return "tok", nil
	}
	p.resolve(collectionWritten)
	require.Equal(t, 2, calls, "the PUT's bearer exchange was not reached")
	admittedHeadBearer = func(string) (string, error) { return "tok", nil }
	_, got, _ := tp.doorA.seen(0, 0)
	require.Empty(t, got)
	named := p.cp.Segment
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0), "a new segment was named while one is owed")
	sha, _, _ := tp.doorA.seen(named.From, named.To)
	require.Equal(t, named.SHA256, sha, "a failed bearer exchange lost the written checkpoint's segment")
}

// TestAnActionAgainstAnotherPlatformThatFindsTheCheckpointHeldWithholds: the
// platform is checked before the checkpoint is taken, so an action against
// another platform that finds it held by another action still withholds the
// session.
func TestAnActionAgainstAnotherPlatformThatFindsTheCheckpointHeldWithholds(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	require.NotNil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, 0))
	st, err := agentSessionStore(sessionTestPrincipal)
	require.NoError(t, err)
	release, err := st.HoldCheckpoint(sessionTestHarness)
	require.NoError(t, err)
	_, err = buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, uploaderTo(tp.srvB, app))
	require.ErrorIs(t, err, agentevent.ErrCheckpointBusy)
	release()
	_, _, before := tp.doorA.seen(0, 0)
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0), "records of an action against another platform were named")
	_, _, after := tp.doorA.seen(0, 0)
	require.Equal(t, before, after)
}

// TestAnotherAgentActingInTheSessionWithholds: an action of another enrolled
// agent (another tenant's, perhaps) inside the harness session puts its
// records in the transcript, so the owning agent's session uploads none.
func TestAnotherAgentActingInTheSessionWithholds(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	require.NotNil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, 0))
	other := "spiffe://cilock.test/tenant/00000000-0000-4000-8000-000000000009/agent/00000000-0000-4000-8000-00000000000a"
	_, err := buildSessionCheckpoint(context.Background(), other, actionRun, nil, uploaderTo(tp.srvA, app))
	require.ErrorIs(t, err, agentevent.ErrOtherAgent)
	_, _, before := tp.doorA.seen(0, 0)
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0), "records of another agent's action were named")
	_, _, after := tp.doorA.seen(0, 0)
	require.Equal(t, before, after)
}

// TestAnActionAgainstAnotherPlatformOutsideARepositoryWithholds: the platform
// binding is checked for an action outside any GitHub repository too, so its
// records never ride a later segment to the session's platform.
func TestAnActionAgainstAnotherPlatformOutsideARepositoryWithholds(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	require.NotNil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, 0))
	require.Nil(t, tp.step(uploaderTo(tp.srvB, ""), `{"n":4}`, 0))
	_, _, before := tp.doorA.seen(0, 0)
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":5}`, 0), "records after an unchecked action were named")
	_, _, after := tp.doorA.seen(0, 0)
	require.Equal(t, before, after)
}

// TestAnOptOutDuringTheActionStopsItsUpload: capture turned off between the
// checkpoint and the write of its collection sends nothing.
func TestAnOptOutDuringTheActionStopsItsUpload(t *testing.T) {
	tp := newTwoPlatforms(t)
	appendLine(t, filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl"), "{\"n\":3}\n")
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, uploaderTo(tp.srvA, "github.com/acme/app"))
	require.NoError(t, err)
	require.NotNil(t, p.cp.Segment)
	tp.doorA.mu.Lock()
	tp.doorA.capture = "off"
	tp.doorA.mu.Unlock()
	p.resolve(collectionWritten)
	_, _, puts := tp.doorA.seen(0, 0)
	require.Zero(t, puts, "a segment was sent after capture was turned off during the action")
}

// TestACaptureRevisionChangeWithholdsTheSession: capture turned off and on
// again between two checkpoints is never seen as off, but its revision moved,
// so the records logged in between are never sent.
func TestACaptureRevisionChangeWithholdsTheSession(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	require.NotNil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":3}`, 0))
	st, err := agentSessionStore(sessionTestPrincipal)
	require.NoError(t, err)
	require.NoError(t, os.Remove(filepath.Join(st.Dir, "capture.json")))
	tp.doorA.mu.Lock()
	tp.doorA.revision += 2 // off, then on
	tp.doorA.mu.Unlock()
	_, _, puts := tp.doorA.seen(0, 0)
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0), "records logged across a capture change were named")
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":5}`, 0))
	_, _, after := tp.doorA.seen(0, 0)
	require.Equal(t, puts, after)
}

// TestACaptureAnswerWithNoRevisionUploadsNothing: a platform that answers no
// revision cannot show a change of the setting, so nothing is sent.
func TestACaptureAnswerWithNoRevisionUploadsNothing(t *testing.T) {
	tp := newTwoPlatforms(t)
	tp.doorA.mu.Lock()
	tp.doorA.noRevision = true
	tp.doorA.mu.Unlock()
	forgetCapture(t)
	require.Nil(t, tp.step(uploaderTo(tp.srvA, "github.com/acme/app"), `{"n":3}`, 0))
	_, _, puts := tp.doorA.seen(0, 0)
	require.Zero(t, puts)
}

// TestARevisionChangeDuringTheActionStopsItsUpload: the segment carries the
// revision the session first read (X-Capture-Revision, which the platform
// checks too), and a fresh read before the PUT that shows another withholds
// the session.
func TestARevisionChangeDuringTheActionStopsItsUpload(t *testing.T) {
	tp := newTwoPlatforms(t)
	app := "github.com/acme/app"
	appendLine(t, filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl"), "{\"n\":3}\n")
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil, uploaderTo(tp.srvA, app))
	require.NoError(t, err)
	require.NotNil(t, p.cp.Segment)
	require.NotNil(t, p.segment.CaptureRevision)
	require.Equal(t, int64(0), *p.segment.CaptureRevision)
	tp.doorA.mu.Lock()
	tp.doorA.revision = 5
	tp.doorA.mu.Unlock()
	p.resolve(collectionWritten)
	_, got, _ := tp.doorA.seen(0, 0)
	require.Empty(t, got, "a segment was stored under another capture revision")
	require.Nil(t, tp.step(uploaderTo(tp.srvA, app), `{"n":4}`, 0))
}

// forgetCapture drops the kept capture answers, as five minutes passing would.
func forgetCapture(t *testing.T) {
	t.Helper()
	st, err := agentSessionStore(sessionTestPrincipal)
	require.NoError(t, err)
	require.NoError(t, os.Remove(filepath.Join(st.Dir, "capture.json")))
}

// startAt starts the session as the SessionStart hook does, for platform: the
// start reads the tenant's capture there and records the consent baseline.
// The transcript is empty when the session starts, as the harness creates it
// with its first message; the two records sessionEnv wrote come after.
func startAt(t *testing.T, platform string) {
	t.Helper()
	path := filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl")
	before, err := os.ReadFile(path) // #nosec G304 -- test temp file
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	payload := `{"session_id":"` + sessionTestHarness + `","transcript_path":"` + path + `"}`
	_, _, err = runSession(t, payload, "start", "--hook", "--adapter", "claude-code", "--platform-url", platform)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, before, 0o600))
}

// TestAStartWithoutConsentFirstUploadsNothing: a start that is explicitly
// offline asks nothing and records no baseline, and a start over a transcript
// that already holds records records none either (consent read then would
// cover records logged before it); neither session ever uploads.
func TestAStartWithoutConsentFirstUploadsNothing(t *testing.T) {
	var startDoor *segmentDoor
	for name, start := range map[string]func(t *testing.T, url string){
		"offline": func(t *testing.T, _ string) {
			path := filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl")
			require.NoError(t, os.WriteFile(path, nil, 0o600))
			payload := `{"session_id":"` + sessionTestHarness + `","transcript_path":"` + path + `"}`
			_, _, err := runSession(t, payload, "start", "--hook", "--adapter", "claude-code", "--platform-url", "")
			require.NoError(t, err)
		},
		"a record logged during the read": func(t *testing.T, url string) {
			path := filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl")
			require.NoError(t, os.WriteFile(path, nil, 0o600))
			startDoor.mu.Lock()
			startDoor.duringRead = func() { _ = os.WriteFile(path, []byte("{\"x\":1}\n"), 0o600) }
			startDoor.mu.Unlock()
			payload := `{"session_id":"` + sessionTestHarness + `","transcript_path":"` + path + `"}`
			_, _, err := runSession(t, payload, "start", "--hook", "--adapter", "claude-code", "--platform-url", url)
			require.NoError(t, err)
		},
		"records already logged": func(t *testing.T, url string) {
			path := filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-repo", sessionTestHarness+".jsonl")
			payload := `{"session_id":"` + sessionTestHarness + `","transcript_path":"` + path + `"}`
			_, _, err := runSession(t, payload, "start", "--hook", "--adapter", "claude-code", "--platform-url", url)
			require.NoError(t, err)
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := sessionEnv(t, sessionTestPrincipal)
			door := &segmentDoor{t: t, stored: map[[3]uint64]string{}, capture: "on"}
			srv := httptest.NewServer(door)
			t.Cleanup(srv.Close)
			prevBearer, prevClient := admittedHeadBearer, segmentClient
			admittedHeadBearer = func(string) (string, error) { return "tok", nil }
			segmentClient = srv.Client()
			t.Cleanup(func() { admittedHeadBearer, segmentClient = prevBearer, prevClient })
			startDoor = door
			start(t, srv.URL)
			door.mu.Lock()
			door.duringRead = nil
			door.mu.Unlock()
			if name == "offline" {
				door.mu.Lock()
				reads := door.captureReads
				door.mu.Unlock()
				require.Zero(t, reads, "an offline start asked the platform")
			}
			appendLine(t, path, "{\"n\":9}\n")
			p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil,
				func() *sessionUploader { return &sessionUploader{platform: srv.URL, repository: "github.com/acme/app"} })
			require.NoError(t, err)
			p.resolve(collectionWritten)
			require.Nil(t, p.cp.Segment)
			_, _, puts := door.seen(0, 0)
			require.Zero(t, puts)
		})
	}
}

// TestAnOptOutBeforeTheFirstActionWithholdsTheSession: capture off when the
// session starts and on again before its first action is a changed revision,
// so the records logged while it was off are never sent.
func TestAnOptOutBeforeTheFirstActionWithholdsTheSession(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	door := &segmentDoor{t: t, stored: map[[3]uint64]string{}, capture: "off", revision: 4}
	srv := httptest.NewServer(door)
	t.Cleanup(srv.Close)
	prevBearer, prevClient := admittedHeadBearer, segmentClient
	admittedHeadBearer = func(string) (string, error) { return "tok", nil }
	segmentClient = srv.Client()
	t.Cleanup(func() { admittedHeadBearer, segmentClient = prevBearer, prevClient })
	startAt(t, srv.URL)
	door.mu.Lock()
	door.capture, door.revision = "on", 5
	door.mu.Unlock()
	st, err := agentSessionStore(sessionTestPrincipal)
	require.NoError(t, err)
	require.NoError(t, os.Remove(filepath.Join(st.Dir, "capture.json")))
	appendLine(t, path, "{\"n\":3}\n")
	p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, nil,
		func() *sessionUploader { return &sessionUploader{platform: srv.URL, repository: "github.com/acme/app"} })
	require.NoError(t, err)
	p.resolve(collectionWritten)
	require.Nil(t, p.cp.Segment, "records logged during an opt-out before the first action were named")
	_, _, puts := door.seen(0, 0)
	require.Zero(t, puts)
}
