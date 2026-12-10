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

package runnersock

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	ne "github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/canonicaljson"
)

// handleGrace is how long past its own timeout a job handle lives (§5.5).
const handleGrace = 10 * time.Minute

// reasonNoGrant is the answer every job gets until the builder grant (P2)
// exists: a node without a grant hardens nothing (design note D9, Q-A).
const reasonNoGrant = "the node holds no builder grant"

// reasonNoSigner is always among a job_end's reasons in this release: the
// server holds no signer at all (design note D7).
const reasonNoSigner = "this cilockd signs no provenance yet"

// Request is one request line and the descriptors that arrived with it.
// The server owns the descriptors and closes every one.
type Request struct {
	Line []byte
	FDs  []*os.File
}

// Jobs is the runner socket's job registry and gate state machine. It holds
// no signer and no key: every job_end answers provenance null.
type Jobs struct {
	// NewHandle returns 32 lowercase hex characters from a CSPRNG.
	NewHandle func() string
	Now       func() time.Time
	// Grant is the node's builder grant (buildergrant.Holder.Current), read at
	// every runner_hello and job_begin. Nil is "no grant".
	Grant func() (ne.NodeBuilderGrantStatement, bool, string)
	// Hardened, when set, decides job_begin's grant half in place of Grant
	// (tests that exercise a hardened job's later messages). Nil uses Grant.
	Hardened func(ne.JobBegin) (bool, string)
	// InfraNetworks are Docker networks the node runs as infrastructure (a
	// mirror, a proxy, a simulator), which a container may join without a
	// resource_create. The grant names them once P2 exists; until then the
	// operator does, and a container on one is recorded, never hardened.
	InfraNetworks map[string]bool

	mu         sync.Mutex
	jobs       map[string]*job    // handle -> live job
	liveIDs    map[string]string  // runner id/job id -> handle
	containers map[string]string  // container id -> handle of the live job it is bound to
	tokens     map[string]*create // every create_token issued, used or not
	announced  map[string]bool    // kind/name of every resource ever announced
	// helloDigest is the configuration digest the last runner_hello was
	// hardened for, "" when it was not.
	helloDigest string
	// helloRunners are the runner ids that runner_hello served.
	helloRunners []string
}

type create struct {
	handle string
	used   bool
}

type job struct {
	handle   string
	key      string
	github   bool // begun by gh_job_begin (§5.8), ended only by gh_job_end
	expires  time.Time
	observe  bool
	hardened bool
	reasons  []string
	res      map[string]bool // kind/name this job announced
	bound    map[string]bool // container ids bound to this job
	open     map[string]bool // stages with an accepted stage_begin and no stage_end
	gated    []string        // stages with both
	tokens   []string        // create tokens issued for this job
	refusals []string        // codes this job was answered with, every one on the record
}

func refusal(code, format string, a ...any) ne.RunnerRefusal {
	return ne.RunnerRefusal{V: ne.RunnerProtocolVersion, Type: ne.MsgRefusal, Code: code, Message: fmt.Sprintf(format, a...)}
}

func result(typ string) string { return ne.RunnerResultType(typ) }

func ok(typ string) ne.OKResult {
	return ne.OKResult{V: ne.RunnerProtocolVersion, Type: result(typ), OK: true}
}

// Handle answers one request. A line that does not parse is refused with
// runner-request and changes no state (design note D5).
func (s *Jobs) Handle(req Request) any {
	defer func() {
		for _, f := range req.FDs {
			_ = f.Close()
		}
	}()
	msg, err := ne.ParseRunnerRequest(req.Line)
	if err != nil {
		// The parse error names keys from the request, and a key can carry
		// anything, the job token included, so the answer is constant text
		// (§5.4: never an echoed request field).
		return refusal(ne.RefuseRunnerRequest, "the request is malformed: an unknown or missing member, a duplicate key, a wrong type, or a value its message refuses")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	s.expire()
	if ans := s.ghMessage(msg, req.FDs); ans != nil {
		return ans
	}
	switch m := msg.(type) {
	case *ne.RunnerHello:
		return s.hello(m, req.Line)
	case *ne.JobBegin:
		return s.jobBegin(m)
	case *ne.CacheRestore:
		// P4 cannot verify a cache provenance; nothing is extracted on the
		// strength of an unchecked archive (design note Q-E).
		return s.withJob(m.JobHandle, m.Mode, func(*job) any {
			return refusal(ne.RefuseRunnerCache, "signed caches are not verified by this cilockd")
		})
	case *ne.JobEnd:
		return s.jobEnd(m, req.FDs)
	}
	return s.perJob(msg)
}

// perJob answers the messages that only move one live job's state.
func (s *Jobs) perJob(msg any) any {
	switch m := msg.(type) {
	case *ne.ResourceCreate:
		return s.withJob(m.JobHandle, m.Mode, func(j *job) any { return s.resourceCreate(j, m) })
	case *ne.ContainerCreate:
		return s.withJob(m.JobHandle, m.Mode, func(j *job) any { return s.containerCreate(j, m) })
	case *ne.ContainerBound:
		return s.withJob(m.JobHandle, m.Mode, func(j *job) any { return s.containerBound(j, m) })
	case *ne.StageBegin:
		return s.withJob(m.JobHandle, m.Mode, func(j *job) any { return s.stageBegin(j, m) })
	case *ne.StageEnd:
		return s.withJob(m.JobHandle, m.Mode, func(j *job) any { return s.stageEnd(j, m) })
	}
	return refusal(ne.RefuseRunnerRequest, "the request type is not served on this socket")
}

func (s *Jobs) init() {
	if s.jobs != nil {
		return
	}
	s.jobs, s.liveIDs, s.containers = map[string]*job{}, map[string]string{}, map[string]string{}
	s.tokens, s.announced = map[string]*create{}, map[string]bool{}
}

// expire drops every job past its handle's life, releasing what it bound.
func (s *Jobs) expire() {
	now := s.Now()
	for h, j := range s.jobs {
		if now.After(j.expires) {
			s.drop(j)
			delete(s.jobs, h)
		}
	}
}

func (s *Jobs) drop(j *job) {
	delete(s.liveIDs, j.key)
	for id := range j.bound {
		delete(s.containers, id)
	}
	// A token is 128 random bits, so once its job is gone a replay of it is
	// simply unknown (runner-bound); keeping it would grow without bound.
	for _, t := range j.tokens {
		delete(s.tokens, t)
	}
}

// live finds the job a handle names and records the message's mode on it.
func (s *Jobs) live(handle, mode string) (*job, any) {
	j, found := s.jobs[handle]
	if !found {
		return nil, refusal(ne.RefuseRunnerJobUnknown, "no live job has this handle")
	}
	j.observe = j.observe || mode == ne.ModeObserve
	return j, nil
}

// withJob runs fn on the live job and records any refusal it answers, which
// costs the job its provenance (§5.5).
func (s *Jobs) withJob(handle, mode string, fn func(*job) any) any {
	j, r := s.live(handle, mode)
	if r != nil {
		return r
	}
	ans := fn(j)
	if rf, isRefusal := ans.(ne.RunnerRefusal); isRefusal {
		j.refusals = append(j.refusals, rf.Code)
	}
	return ans
}

// hello answers runner_hello. config_sha256 is the canonical digest of the
// config member exactly as the runner sent it (G6), never of a re-encoding.
func (s *Jobs) hello(m *ne.RunnerHello, line []byte) any {
	var raw struct {
		Config json.RawMessage `json:"config"`
	}
	digest := ""
	err := json.Unmarshal(line, &raw)
	if err == nil {
		digest, err = canonicaljson.Digest(raw.Config)
	}
	if err != nil {
		return refusal(ne.RefuseRunnerConfig, "the configuration could not be encoded")
	}
	// The node rules come first, so an operator sees what to fix in the
	// configuration before the grant it would need.
	reasons := append(helloRules(m), s.helloGrant(digest, m.Config)...)
	s.helloDigest, s.helloRunners = "", nil
	if len(reasons) == 0 {
		s.helloDigest = digest
		for _, r := range m.Config.Runners {
			s.helloRunners = append(s.helloRunners, r.ID)
		}
	}
	return ne.RunnerHelloResult{V: ne.RunnerProtocolVersion, Type: result(m.Type),
		ConfigSHA256: digest, Hardened: len(reasons) == 0, Reason: strings.Join(reasons, "; ")}
}

func (s *Jobs) jobBegin(m *ne.JobBegin) any {
	key := m.RunnerID + "/" + m.Job.ID
	if _, dup := s.liveIDs[key]; dup {
		return refusal(ne.RefuseRunnerJobLive, "a job with this runner and job id is live")
	}
	// A job rule that fails is never outvoted by the grant: every reason is
	// named, the rules first (§6.3).
	reasons := jobRules(m)
	if s.Hardened == nil {
		reasons = append(reasons, s.matchJob(m)...)
	} else if granted, why := s.Hardened(*m); !granted {
		reasons = append(reasons, cmp.Or(why, "the builder grant does not cover this job"))
	}
	hardened, why := len(reasons) == 0, strings.Join(reasons, "; ")
	j := &job{handle: s.NewHandle(), key: key, observe: m.Mode == ne.ModeObserve, hardened: hardened,
		expires: s.Now().Add(time.Duration(m.Job.TimeoutS)*time.Second + handleGrace),
		res:     map[string]bool{}, bound: map[string]bool{}, open: map[string]bool{}}
	if _, taken := s.jobs[j.handle]; taken || len(j.handle) != 32 {
		return refusal(ne.RefuseRunnerRequest, "no job handle could be issued")
	}
	if !hardened {
		j.reasons = append(j.reasons, why)
	}
	s.jobs[j.handle], s.liveIDs[key] = j, j.handle
	res := ne.JobBeginResult{V: ne.RunnerProtocolVersion, Type: result(m.Type), JobHandle: j.handle, Hardened: hardened}
	if !hardened {
		res.Reason = why
	}
	return res
}

func (s *Jobs) resourceCreate(j *job, m *ne.ResourceCreate) any {
	k := m.Kind + "/" + m.Name
	if s.announced[k] {
		return refusal(ne.RefuseRunnerResource, "this %s name was announced before", m.Kind)
	}
	s.announced[k], j.res[k] = true, true
	return ok(m.Type)
}

// helperPinned is an image reference pinned by digest (§5.7).
var helperPinned = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// dockerNetworks are Docker's own network modes, never a per-build network.
func dockerNetwork(mode string) bool {
	switch mode {
	case "", "default", "bridge", "host", "none":
		return true
	}
	return strings.HasPrefix(mode, "container:")
}

func (s *Jobs) containerCreate(j *job, m *ne.ContainerCreate) any {
	for _, v := range m.HostConfig.Volumes {
		if !j.res["volume/"+v.Name] {
			return refusal(ne.RefuseRunnerResource, "a volume this job did not announce")
		}
	}
	switch nm := m.HostConfig.NetworkMode; {
	case j.res["network/"+nm]:
	case s.InfraNetworks[nm]:
		j.reasons = append(j.reasons, "a container is on a node infrastructure network the grant does not yet name")
	case j.github && !dockerNetwork(nm):
		// Mode A has no resource_create: the job network is the registrar's
		// word until the authorization plugin observes it (P5a, P11).
		j.reasons = append(j.reasons, "the job network was not announced, so it is the registrar's word")
	case dockerNetwork(nm):
		// Docker's own networks are refused for hardening by the create
		// rules (P5a); this release records them.
		j.reasons = append(j.reasons, "a container is not on the job's per-build network")
	default:
		return refusal(ne.RefuseRunnerResource, "a network this job did not announce")
	}
	token := s.NewHandle()
	if _, taken := s.tokens[token]; taken || len(token) != 32 {
		return refusal(ne.RefuseRunnerCreate, "no create token could be issued")
	}
	s.tokens[token] = &create{handle: j.handle}
	j.tokens = append(j.tokens, token)
	return ne.ContainerCreateResult{V: ne.RunnerProtocolVersion, Type: result(m.Type), OK: true, CreateToken: token}
}

func (s *Jobs) containerBound(j *job, m *ne.ContainerBound) any {
	c, issued := s.tokens[m.CreateToken]
	switch {
	case !issued || c.handle != j.handle:
		return refusal(ne.RefuseRunnerBound, "this create token was not issued for this job")
	case c.used:
		return refusal(ne.RefuseRunnerToken, "this create token was used before")
	}
	if _, taken := s.containers[m.ContainerID]; taken {
		return refusal(ne.RefuseRunnerContainerBound, "this container is bound to a live job")
	}
	c.used = true
	s.containers[m.ContainerID], j.bound[m.ContainerID] = j.handle, true
	return ok(m.Type)
}

func (s *Jobs) stageBegin(j *job, m *ne.StageBegin) any {
	for _, id := range m.Containers {
		if !j.bound[id] {
			return refusal(ne.RefuseRunnerContainerBound, "a container the stage names is not bound to this job")
		}
	}
	if j.open[m.Stage] {
		return refusal(ne.RefuseRunnerStageState, "this stage already has an open stage_begin")
	}
	j.open[m.Stage] = true
	return ok(m.Type)
}

func (s *Jobs) stageEnd(j *job, m *ne.StageEnd) any {
	if !j.open[m.Stage] {
		return refusal(ne.RefuseRunnerStageState, "this stage has no open stage_begin")
	}
	delete(j.open, m.Stage)
	j.gated = append(j.gated, m.Stage)
	return ok(m.Type)
}

func (s *Jobs) jobEnd(m *ne.JobEnd, fds []*os.File) any {
	return s.withJob(m.JobHandle, m.Mode, func(j *job) any { return s.endJob(j, m, fds) })
}

func (s *Jobs) endJob(j *job, m *ne.JobEnd, fds []*os.File) any {
	if j.github {
		return refusal(ne.RefuseRunnerJobUnknown, "this handle names a GitHub job; it ends with gh_job_end")
	}
	for _, sub := range m.Subjects {
		if sub.FD == nil {
			continue
		}
		if *sub.FD >= len(fds) {
			return refusal(ne.RefuseRunnerSubject, "a subject names a descriptor that was not sent")
		}
		if st, err := fds[*sub.FD].Stat(); err != nil || !st.Mode().IsRegular() {
			return refusal(ne.RefuseRunnerSubject, "a subject's descriptor is not a regular file")
		}
	}
	s.drop(j)
	delete(s.jobs, j.handle)
	reasons := unsignedBecause(j, m.Status, m.Stages)
	if n := len(j.refusals) - len(withoutCode(j.refusals, ne.RefuseRunnerCache)); n > 0 {
		// A refused cache restore extracts nothing, so the job ran cold and its
		// output does not rest on the cache; it is recorded, and it does not
		// cost the job its provenance (PROTOCOL-cilock.md, cache_restore).
		reasons = append(reasons, fmt.Sprintf("%d cache restore(s) refused; the job ran cold", n))
	}
	return ne.JobEndResult{V: ne.RunnerProtocolVersion, Type: result(m.Type), Reason: strings.Join(reasons, "; ")}
}

// withoutCode is codes with every occurrence of code removed.
func withoutCode(codes []string, code string) []string {
	var out []string
	for _, c := range codes {
		if c != code {
			out = append(out, c)
		}
	}
	return out
}

// unsignedBecause is the one gate a signer will sit behind (P7): a job may
// be signed only when it names no reason. A job any of whose messages said
// observe always has one (red team H2, design note D7), and in this release
// every job has reasonNoSigner.
func unsignedBecause(j *job, status string, stages []string) []string {
	reasons := append([]string{}, j.reasons...)
	for _, st := range stages {
		if userCode(st) && !slices.Contains(j.gated, st) {
			reasons = append(reasons, "stage "+st+" ran user code without an accepted stage_begin and stage_end")
			break
		}
	}
	if j.observe {
		reasons = append(reasons, "a message for this job said observe, and observe never signs")
	}
	if status != "success" {
		reasons = append(reasons, "the job did not succeed")
	}
	if len(j.open) > 0 {
		reasons = append(reasons, "a stage has a stage_begin and no stage_end")
	}
	if blocking := withoutCode(j.refusals, ne.RefuseRunnerCache); len(blocking) > 0 {
		reasons = append(reasons, "the job was refused: "+strings.Join(blocking, ", "))
	}
	reasons = append(reasons, reasonNoSigner)
	return reasons
}

// userCode is a stage that runs the job's own script (§5.5, job_end).
func userCode(stage string) bool {
	return strings.HasPrefix(stage, "step_") || stage == "after_script"
}
