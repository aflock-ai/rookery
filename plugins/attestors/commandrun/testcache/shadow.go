// Copyright 2026 The Rookery Contributors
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

package testcache

import (
	"errors"
	"fmt"
	"os/exec"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/readset"
)

// Decision is what a cache would have done before the run. In shadow mode it
// is a report: no code path here returns it to a caller that can skip.
type Decision struct {
	WouldHit bool `json:"would_hit"`
	// WouldHitRelaxed is WouldHit over entries whose only refusal is a gap in
	// the recorder's own coverage. It is a measurement; nothing may act on it.
	WouldHitRelaxed bool   `json:"would_hit_relaxed"`
	RelaxedMismatch string `json:"relaxed_mismatch,omitempty"` // first changed input of the newest relaxed candidate
	HitKey          string `json:"hit_key,omitempty"`
	Candidates      int    `json:"candidates"`
	Reason          string `json:"reason"`
	VerifyMS        int64  `json:"verify_ms"`
}

// Event is one shadow record: the run's key, what the cache would have done,
// and what the bookkeeping cost.
type Event struct {
	Time     time.Time           `json:"time"`
	Step     string              `json:"step"`
	Pre      string              `json:"pre"`
	Key      string              `json:"key,omitempty"`
	Decision Decision            `json:"decision"`
	Verdict  string              `json:"verdict"`
	Servable bool                `json:"servable"`
	Relaxed  bool                `json:"relaxed"`
	Gaps     []readset.Gap       `json:"gaps,omitempty"`
	Refusals []string            `json:"refusals,omitempty"`
	Detail   map[string][]string `json:"detail,omitempty"`
	Recorder string              `json:"recorder,omitempty"`
	Reads    int                 `json:"reads"`
	Probes   int                 `json:"probes"`
	Listings int                 `json:"listings"`
	Execs    int                 `json:"execs"`
	WallMS   int64               `json:"wall_ms"`
	HashMS   int64               `json:"hash_ms"`
	Err      string              `json:"err,omitempty"`
}

// Shadow records and compares; it never skips.
type Shadow struct {
	Store Store
	Now   func() time.Time
}

func (sh *Shadow) now() time.Time {
	if sh.Now != nil {
		return sh.Now()
	}
	return time.Now()
}

// Pending is a run that has been looked up and not yet recorded.
type Pending struct {
	sh   *Shadow
	spec Spec
	pre  string
	dec  Decision
	err  error
}

// Decision is the lookup's answer, for reporting only.
func (p *Pending) Decision() Decision { return p.dec }

// Begin does the consumer's work before the run: find candidates under the
// pre-key and re-hash the newest ones' manifests against the tree now. A spec
// or store error is kept and shows up in the event; it never stops the run.
func (sh *Shadow) Begin(spec Spec) *Pending {
	p := &Pending{sh: sh, spec: spec}
	p.pre, p.err = spec.PreKey()
	if p.err != nil {
		p.dec.Reason = "bad-spec"
		return p
	}
	start := time.Now()
	cands, tooMany, err := sh.Store.Candidates(p.pre, false)
	switch {
	case err != nil:
		p.err, p.dec.Reason = err, "store-unreadable"
	case tooMany:
		p.dec.Reason = "too-many-entries"
	case len(cands) == 0:
		p.dec.Reason = "no-entry"
	default:
		p.dec.Candidates = len(cands)
		for i, c := range cands {
			mm := spec.Verify(c.Manifest)
			if len(mm) == 0 {
				p.dec.WouldHit, p.dec.HitKey, p.dec.Reason = true, c.Key, "hit"
				break
			}
			if i == 0 {
				p.dec.Reason = "mismatch: " + mm[0].String()
			}
		}
	}
	if !p.dec.WouldHit && p.err == nil {
		if all, many, err := sh.Store.Candidates(p.pre, true); err == nil && !many {
			for i, c := range all {
				mm := spec.Verify(c.Manifest)
				if len(mm) == 0 {
					p.dec.WouldHitRelaxed = true
					break
				}
				if i == 0 {
					p.dec.RelaxedMismatch = fmt.Sprintf("%d changed; first: %s", len(mm), mm[0])
				}
			}
		}
	} else if p.dec.WouldHit {
		p.dec.WouldHitRelaxed = true
	}
	p.dec.VerifyMS = time.Since(start).Milliseconds() // both lookups: what a CI run pays
	return p
}

// Finish records the run. rs is nil when no recorder ran. The returned error
// is about the bookkeeping only; the command's verdict is runErr's and is not
// touched.
func (p *Pending) Finish(rs *readset.ReadSet, runErr error, wall time.Duration) (Event, error) {
	ev := Event{Time: p.sh.now(), Step: p.spec.Step, Pre: p.pre, Decision: p.dec, Verdict: "pass", WallMS: wall.Milliseconds()}
	if runErr != nil {
		ev.Verdict = "fail"
		ev.Refusals = append(ev.Refusals, RefuseVerdictFail)
	}
	if p.err != nil {
		ev.Err = p.err.Error()
		return ev, p.sh.Store.Append(ev)
	}
	if rs == nil {
		ev.Refusals = append(ev.Refusals, RefuseNoRecorder)
		return ev, p.sh.Store.Append(ev)
	}
	hashStart := time.Now()
	m, refusals, detail, err := p.spec.BuildDetail(*rs)
	ev.Detail = detail
	ev.HashMS = time.Since(hashStart).Milliseconds()
	if err != nil {
		ev.Err = err.Error()
		return ev, p.sh.Store.Append(ev)
	}
	ev.Refusals = append(ev.Refusals, refusals...)
	ev.Servable = len(ev.Refusals) == 0
	ev.Gaps = rs.Gaps
	ev.Relaxed = true
	for _, r := range ev.Refusals {
		if r != RefuseIncomplete {
			ev.Relaxed = false
		}
	}
	ev.Key = Key(p.pre, m)
	ev.Recorder = rs.Recorder
	ev.Reads, ev.Probes, ev.Listings, ev.Execs = len(m.Reads), len(m.Probes), len(m.Listings), len(m.Execs)
	e := Entry{V: Version, Step: p.spec.Step, Pre: p.pre, Key: ev.Key, Manifest: m,
		Verdict: ev.Verdict, Servable: ev.Servable, Relaxed: ev.Relaxed, Refusals: ev.Refusals, Recorder: rs.Recorder, Trust: rs.Trust,
		Gaps: rs.Gaps, WallMS: ev.WallMS, HashMS: ev.HashMS, CreatedAt: ev.Time}
	// Only an entry a lookup could ever pick is stored: a failed or refused run
	// lives in the event log, not in the candidate directory the cap counts.
	var putErr error
	if e.Verdict == "pass" && (e.Servable || e.Relaxed) {
		putErr = p.sh.Store.Put(e)
	}
	if putErr != nil {
		ev.Err = putErr.Error()
	}
	return ev, errors.Join(putErr, p.sh.Store.Append(ev))
}

// Run executes cmd exactly once, under the recorder when this host has one and
// plainly when it does not, and files the shadow record. It returns cmd's own
// error whatever the cache would have said or failed to do: a would-hit never
// skips the command, and a panic in the bookkeeping is swallowed.
func (sh *Shadow) Run(spec Spec, cmd *exec.Cmd) (ev Event, runErr error) {
	var p *Pending
	func() {
		defer func() { _ = recover() }()
		p = sh.Begin(spec)
	}()
	rec := newRecorder()
	recording := false
	start := time.Now()
	if rec != nil {
		if ok, _ := rec.Available(); ok {
			if err := rec.Start(cmd); err == nil {
				recording = true
			} else if cmd.Process != nil {
				return ev, fmt.Errorf("testcache: recorder started the command and failed: %w", err)
			}
		}
	}
	var rs *readset.ReadSet
	if recording {
		got, err := rec.Wait()
		runErr = err
		rs = &got
	} else {
		runErr = cmd.Run()
	}
	wall := time.Since(start)
	func() {
		defer func() { _ = recover() }()
		if p != nil {
			ev, _ = p.Finish(rs, runErr, wall)
		}
	}()
	return ev, runErr
}
