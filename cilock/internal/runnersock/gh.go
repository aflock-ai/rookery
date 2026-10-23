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
	"os"
	"strconv"
	"strings"
	"time"

	ne "github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// ghJobLife bounds a GitHub job handle: the request carries no timeout, and
// GitHub cancels a self-hosted job queued for 24 hours.
const ghJobLife = 24 * time.Hour

// reasonNoLookup is in every gh_job_end's reasons: the platform's jobs
// lookup (P11, Q7) that provenance rests on does not exist yet.
const reasonNoLookup = "the platform's GitHub jobs lookup is not built"

// ghMessage answers a GitHub Mode A request, or returns nil for any other.
func (s *Jobs) ghMessage(msg any, fds []*os.File) any {
	switch m := msg.(type) {
	case *ne.GHPoolBegin:
		// A pool is capacity pre-created for a hardened runner group, and an
		// ungranted node has none (design note Q-B).
		return refusal(ne.RefuseRunnerGrant, "no builder grant names this runner group")
	case *ne.GHPoolRelease:
		return refusal(ne.RefuseRunnerPool, "no pooled container is live under this handle")
	case *ne.GHJobBegin:
		return s.ghJobBegin(m)
	case *ne.GHJobEnd:
		return s.withJob(m.JobHandle, m.Mode, func(j *job) any { return s.ghJobEnd(j, m, fds) })
	case *ne.ContainerCreate:
		if m.PoolHandle != "" {
			return refusal(ne.RefuseRunnerPool, "no pooled container is live under this handle")
		}
	case *ne.ContainerBound:
		if m.PoolHandle != "" {
			return refusal(ne.RefuseRunnerPool, "no pooled container is live under this handle")
		}
	}
	return nil
}

func (s *Jobs) ghJobBegin(m *ne.GHJobBegin) any {
	key := "github/" + strconv.FormatInt(m.RunnerID, 10)
	if _, dup := s.liveIDs[key]; dup {
		return refusal(ne.RefuseRunnerJobLive, "a job for this runner id is live")
	}
	if m.PoolContainerID != "" {
		return refusal(ne.RefuseRunnerPool, "no pooled container is live with this id")
	}
	j := &job{handle: s.NewHandle(), key: key, github: true, observe: m.Mode == ne.ModeObserve,
		expires: s.Now().Add(ghJobLife + handleGrace), reasons: []string{reasonNoGrant},
		res: map[string]bool{}, bound: map[string]bool{}, open: map[string]bool{}}
	if _, taken := s.jobs[j.handle]; taken || len(j.handle) != 32 {
		return refusal(ne.RefuseRunnerRequest, "no job handle could be issued")
	}
	s.jobs[j.handle], s.liveIDs[key] = j, j.handle
	return ne.GHJobBeginResult{V: ne.RunnerProtocolVersion, Type: result(m.Type), JobHandle: j.handle, Hardened: false}
}

func (s *Jobs) ghJobEnd(j *job, m *ne.GHJobEnd, fds []*os.File) any {
	if !j.github {
		return refusal(ne.RefuseRunnerJobUnknown, "this handle names a GitLab job")
	}
	for _, sub := range m.Subjects {
		if sub.FD >= len(fds) {
			return refusal(ne.RefuseRunnerSubject, "a subject names a descriptor that was not sent")
		}
		if st, err := fds[sub.FD].Stat(); err != nil || !st.Mode().IsRegular() {
			return refusal(ne.RefuseRunnerSubject, "a subject's descriptor is not a regular file")
		}
	}
	s.drop(j)
	delete(s.jobs, j.handle)
	status := "success"
	if m.ExitCode != 0 {
		status = "failed"
	}
	reasons := unsignedBecause(j, status, nil)
	reasons = append(reasons, reasonNoLookup)
	return ne.JobEndResult{V: ne.RunnerProtocolVersion, Type: result(m.Type), Reason: strings.Join(reasons, "; ")}
}
