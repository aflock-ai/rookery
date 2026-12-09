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
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/cilock/agentevent"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	agentsession "github.com/aflock-ai/rookery/plugins/attestors/agent-session"
)

// Checkpoints ride attested actions (agent-sessions.md section 4, 13.1): when
// the enrolled agent that signs an action has a live session here, the
// action's collection carries an agent-session/v0.2 record of the session's
// current tree head. Capture never stops an action: a failure is a warning
// and the action is signed without the record.

// sessionSigner is the SPIFFE ID of the enrolled agent that signs ro, or
// "" for any other signer. Tests that sign offline with a file key replace it.
var sessionSigner = func(ro options.RunOptions) string { return ro.ResolvedAgentPrincipal() }

// pendingCheckpoint is the agent-session record of an action being signed,
// which holds the session's checkpoint until resolve. The zero value is no
// record.
type pendingCheckpoint struct {
	cp      *agentsession.Attestor
	st      agentevent.Store
	harness string
	release func()
}

func (p pendingCheckpoint) attestor() attestation.Attestor {
	if p.cp == nil {
		return nil
	}
	return p.cp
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
	if outcome == collectionUnknown {
		log.Warnf("agent-session: whether this action's collection was stored is unknown; the session's next checkpoint starts a new epoch")
		return
	}
	written := outcome == collectionWritten
	if err := p.st.ResolveCheckpoint(p.harness, p.cp.Epoch, agentevent.Head(p.cp.TreeHead), written); err != nil {
		log.Warnf("agent-session: recording the outcome of this action's checkpoint: %v; the next action starts a new epoch", err)
	}
}

// sessionCheckpoint is the agent-session record for the action ro signs, or
// none when no session of the signing agent is live.
func sessionCheckpoint(ro options.RunOptions) pendingCheckpoint {
	principal := sessionSigner(ro)
	if principal == "" {
		return pendingCheckpoint{} // only an enrolled agent's actions are checkpoints
	}
	p, err := buildSessionCheckpoint(principal, sessionActionFor(ro))
	if err != nil {
		if !errors.Is(err, agentevent.ErrNoLiveSession) && !errors.Is(err, agentevent.ErrSessionEnded) {
			log.Warnf("agent-session: %v; this action carries no session checkpoint", err)
		}
		return pendingCheckpoint{}
	}
	return p
}

// withSessionCheckpoint adds cp to attestors, in place of an agent-session
// named with -a (which cannot attest unfilled), or returns attestors as they
// are when cp is nil.
func withSessionCheckpoint(attestors []attestation.Attestor, cp attestation.Attestor) []attestation.Attestor {
	if cp == nil {
		return attestors
	}
	out := attestors[:0:0]
	for _, a := range attestors {
		if a.Name() != agentsession.Name {
			out = append(out, a)
		}
	}
	return append(out, cp)
}

// The actions of agent-sessions.md 13.1 that cilock signs today. A push
// checkpoint (previous = the platform's admitted head) is a later change.
const (
	actionRun    = "run"
	actionAttest = "attest"
)

// sessionActionFor is the action the signing command named: cilock run sets
// none, so a run is a run whatever it wraps and whatever its step is named.
func sessionActionFor(ro options.RunOptions) string {
	if ro.SessionAction == "" {
		return actionRun
	}
	return ro.SessionAction
}

// ErrNoCaptureTier: a session with no recorded capture tier (started by
// hand, or by a cilock that did not record one) carries no checkpoint.
var ErrNoCaptureTier = errors.New("the session's capture tier is unknown (it was started by hand, or by an older cilock); start it again through the harness hook (cilock agent hook install) to resume checkpoints")

func buildSessionCheckpoint(principal, action string) (pendingCheckpoint, error) {
	st, err := agentSessionStore(principal)
	if err != nil {
		return pendingCheckpoint{}, err
	}
	// Both harness ids set names no session: CILOCK_SESSION_ID would name the
	// outer harness's session for an action the inner one runs.
	adapter, harness, err := agentevent.HarnessFromEnv(os.Getenv)
	if err != nil {
		return pendingCheckpoint{}, err
	}
	st.Adapter = adapter
	h, _, err := st.Live(os.Getenv("CILOCK_SESSION_ID"), harness)
	if err != nil {
		return pendingCheckpoint{}, err
	}
	release, err := st.HoldCheckpoint(h)
	if err != nil {
		return pendingCheckpoint{}, err
	}
	cp, err := heldCheckpoint(st, h, adapter, action)
	if err != nil {
		release()
		return pendingCheckpoint{}, err
	}
	return pendingCheckpoint{cp: cp, st: st, harness: h, release: release}, nil
}

// heldCheckpoint builds the record while the action holds the checkpoint.
func heldCheckpoint(st agentevent.Store, h, adapter, action string) (*agentsession.Attestor, error) {
	synced, err := st.Checkpoint(h)
	if err != nil {
		return nil, err
	}
	// The session as the sync read it, under the same lock: a resume by hand
	// since Live has cleared the tier.
	s := synced.Session
	var cp *agentsession.Attestor
	if s.Tier == "" {
		err = ErrNoCaptureTier
	} else {
		cp, err = checkpointRecord(h, adapter, s, action, synced)
	}
	if err != nil {
		// No collection carries this take: drop it.
		return nil, errors.Join(err, st.ResolveCheckpoint(h, synced.State.Epoch, synced.State.Head, false))
	}
	return cp, nil
}

// checkpointRecord is the record of synced for action: previous is the
// session's last signed checkpoint.
func checkpointRecord(h, adapter string, s agentevent.Session, action string, synced agentevent.Synced) (*agentsession.Attestor, error) {
	prev := synced.Previous
	consistency, err := proveFrom(synced, prev)
	if err != nil {
		return nil, err
	}
	adapterName := firstNonEmpty(s.Adapter, adapter)
	rec := agentsession.Attestor{
		Session: agentsession.Session{
			ID: s.ID, Agent: s.Agent, Node: s.Node, StartedAt: s.StartedAt, Nonce: s.Nonce, Parent: s.Parent,
			Harness: adapterName, HarnessSession: h,
		},
		Action:      action,
		TreeHead:    agentsession.Head(synced.State.Head),
		Consistency: consistency,
		Epoch:       synced.State.Epoch,
		Capture:     agentsession.Capture{Tier: s.Tier, Adapter: adapterName},
	}
	if prev != nil {
		p := agentsession.Head(*prev)
		rec.Previous = &p
	}
	return agentsession.NewCheckpoint(rec)
}

// proveFrom is the consistency proof from prev to the synced head. prev must
// be a prefix of the epoch's log: a head the log does not extend has no
// proof, and the record is not signed.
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
