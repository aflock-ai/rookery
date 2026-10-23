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

package runnersock

import (
	"os"
	"strings"
	"testing"

	ne "github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

// A GitHub Mode A job from the registrar's vectors: begin, one runner
// container created and bound, end with a subject. It never signs.
func TestGitHubJobRunsToEndUnsigned(t *testing.T) {
	for _, mode := range []string{ne.ModeEnforce, ne.ModeObserve} {
		h := newHarness(t)
		r, isResult := h.send("github/gh_job_begin", "", mode).(ne.GHJobBeginResult)
		require.True(t, isResult)
		require.False(t, r.Hardened)
		cr, isResult := h.send("github/container_create/job", r.JobHandle, mode).(ne.ContainerCreateResult)
		require.True(t, isResult)
		require.IsType(t, ne.OKResult{}, h.send("gitlab/container_bound", r.JobHandle, mode,
			`"create_token":"`+vectorHandle+`"`, `"create_token":"`+cr.CreateToken+`"`))
		f, err := os.CreateTemp(t.TempDir(), "subject")
		require.NoError(t, err)
		line := strings.ReplaceAll(h.v["github/gh_job_end"], vectorHandle, r.JobHandle)
		line = strings.Replace(line, `"mode":"enforce"`, `"mode":"`+mode+`"`, 1)
		end, isResult := h.answer([]byte(line), []*os.File{f}).(ne.JobEndResult)
		require.True(t, isResult, "%s", mode)
		require.Nil(t, end.Provenance)
		require.Contains(t, end.Reason, reasonNoLookup)
		if mode == ne.ModeObserve {
			require.Contains(t, end.Reason, "observe never signs")
		}
	}
}

func TestGitHubRefusals(t *testing.T) {
	h := newHarness(t)
	// Q-B: no grant, no pool.
	requireRefused(t, h.send("github/gh_pool_begin", "", ""), ne.RefuseRunnerGrant)
	requireRefused(t, h.send("github/gh_pool_release", "", ""), ne.RefuseRunnerPool)
	requireRefused(t, h.send("github/container_create/pool", "", ""), ne.RefuseRunnerPool)
	requireRefused(t, h.send("github/container_bound/pool", "", ""), ne.RefuseRunnerPool)
	requireRefused(t, h.send("github/gh_job_begin/pooled", "", ""), ne.RefuseRunnerPool)

	r := h.send("github/gh_job_begin", "", "").(ne.GHJobBeginResult)
	// One handle per runner id (§5.8).
	requireRefused(t, h.send("github/gh_job_begin", "", ""), ne.RefuseRunnerJobLive)
	// A GitHub job is not ended by job_end, nor a GitLab job by gh_job_end.
	requireRefused(t, h.send("gitlab/job_end/failed-observe", r.JobHandle, ""), ne.RefuseRunnerJobUnknown)
	g := begin(h, "1", "")
	requireRefused(t, h.send("github/gh_job_end/no-job-report", g, ""), ne.RefuseRunnerJobUnknown)
	// A subject descriptor that was not sent.
	requireRefused(t, h.send("github/gh_job_end", r.JobHandle, ""), ne.RefuseRunnerSubject)
	end := h.send("github/gh_job_end/no-job-report", r.JobHandle, "").(ne.JobEndResult)
	require.Contains(t, end.Reason, "the job did not succeed")
	require.Contains(t, end.Reason, ne.RefuseRunnerSubject, "the refused gh_job_end is on the record")
}
