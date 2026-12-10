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
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	ne "github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

const (
	vectorHandle = "0123456789abcdef0123456789abcdef"
	tHex64       = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tHex64b      = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

// The requests come from the shared vectors (design note D6), so the server
// is driven by exactly what the forks send.
func vectors(t *testing.T) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "attestation", "standards", "nodeevidence", "testdata", "runner_vectors.json"))
	require.NoError(t, err)
	var f struct {
		Vectors []struct {
			Name   string `json:"name"`
			Accept bool   `json:"accept"`
			Line   string `json:"line"`
		} `json:"vectors"`
	}
	require.NoError(t, json.Unmarshal(b, &f))
	out := map[string]string{}
	for _, v := range f.Vectors {
		if v.Accept {
			out[v.Name] = v.Line
		}
	}
	return out
}

type harness struct {
	t     *testing.T
	s     *Jobs
	v     map[string]string
	now   time.Time
	n     int
	lines []string // every answer, encoded
}

func newHarness(t *testing.T) *harness {
	h := &harness{t: t, v: vectors(t), now: time.Unix(1_800_000_000, 0)}
	h.s = &Jobs{
		NewHandle: func() string { h.n++; return fmt.Sprintf("%032x", h.n) },
		Now:       func() time.Time { return h.now },
		// Every rule a grant would decide is met, so only the rule under
		// test can stop a job from signing.
		Hardened: func(ne.JobBegin) (bool, string) { return true, "" },
	}
	return h
}

// send rewrites a vector for this job and answers it. mode "" keeps the
// vector's own mode; the rest are old/new string pairs.
func (h *harness) send(name, handle, mode string, repl ...string) any {
	h.t.Helper()
	line, found := h.v[name]
	require.True(h.t, found, name)
	line = strings.ReplaceAll(line, `"job_handle":"`+vectorHandle+`"`, `"job_handle":"`+handle+`"`)
	if mode != "" {
		line = strings.Replace(line, `"mode":"enforce"`, `"mode":"`+mode+`"`, 1)
		line = strings.Replace(line, `"mode":"observe"`, `"mode":"`+mode+`"`, 1)
	}
	for i := 0; i+1 < len(repl); i += 2 {
		line = strings.ReplaceAll(line, repl[i], repl[i+1])
	}
	return h.answer([]byte(line), nil)
}

func (h *harness) answer(line []byte, fds []*os.File) any {
	ans := h.s.Handle(Request{Line: line, FDs: fds})
	b, err := json.Marshal(ans)
	require.NoError(h.t, err)
	h.lines = append(h.lines, string(b))
	return ans
}

func requireRefused(t *testing.T, ans any, code string) {
	t.Helper()
	r, isRefusal := ans.(ne.RunnerRefusal)
	require.True(t, isRefusal, "want refusal %s, got %#v", code, ans)
	require.Equal(t, code, r.Code)
	require.Equal(t, ne.RunnerProtocolVersion, r.V)
}

func begin(h *harness, jobID, mode string) string {
	h.t.Helper()
	ans := h.send("gitlab/job_begin/artifactory", "", mode, `"id":"123"`, `"id":"`+jobID+`"`)
	r, isResult := ans.(ne.JobBeginResult)
	require.True(h.t, isResult, "%#v", ans)
	return r.JobHandle
}

// steps is a whole job in the GitLab fork's order. Each step answers ok.
func runJob(h *harness, observeAt int) ne.JobEndResult {
	h.t.Helper()
	modeAt := func(i int) string {
		if i == observeAt {
			return ne.ModeObserve
		}
		return ne.ModeEnforce
	}
	jobID := fmt.Sprintf("j%d", observeAt+100)
	handle := begin(h, jobID, modeAt(0))
	vol, net := "runner-"+jobID+"-build", "runner-net-"+jobID
	require.IsType(h.t, ne.OKResult{}, h.send("gitlab/resource_create/volume", handle, modeAt(1), "runner-12-build", vol))
	require.IsType(h.t, ne.OKResult{}, h.send("gitlab/resource_create/network", handle, modeAt(2), "runner-net-123", net))
	ans := h.send("gitlab/container_create/build", handle, modeAt(3), "runner-12-build", vol, "runner-net-123", net)
	cr, isResult := ans.(ne.ContainerCreateResult)
	require.True(h.t, isResult, "%#v", ans)
	cid := strings.Repeat(string("0123456789abcdef"[(observeAt+16)%16]), 64)
	require.IsType(h.t, ne.OKResult{}, h.send("gitlab/container_bound", handle, modeAt(4),
		`"create_token":"`+vectorHandle+`"`, `"create_token":"`+cr.CreateToken+`"`, tHex64, cid))
	require.IsType(h.t, ne.OKResult{}, h.send("gitlab/stage_begin/script", handle, modeAt(5), `"containers":["`+tHex64+`"]`, `"containers":["`+cid+`"]`))
	require.IsType(h.t, ne.OKResult{}, h.send("gitlab/stage_end/ok", handle, modeAt(6)))
	end := h.send("gitlab/job_end/failed-observe", handle, modeAt(7), `"status":"failed"`, `"status":"success"`)
	r, isResult := end.(ne.JobEndResult)
	require.True(h.t, isResult, "%#v", end)
	return r
}

func TestAWellFormedJobRunsToJobEnd(t *testing.T) {
	h := newHarness(t)
	r := runJob(h, -1)
	require.Nil(t, r.Provenance)
	require.Equal(t, reasonNoSigner, r.Reason, "only the missing signer stops this job")
	for _, l := range h.lines {
		require.Contains(t, l, `"v":2`)
		require.Contains(t, l, `_result"`)
	}
}

// Red team H2: a job any of whose messages said observe never signs. Every
// message of the job is made observe in turn, and the hardened hook says yes,
// so observe alone must stop it.
func TestObserveNeverSigns(t *testing.T) {
	for i := range 8 {
		h := newHarness(t)
		r := runJob(h, i)
		require.Nil(t, r.Provenance, "message %d", i)
		require.Contains(t, r.Reason, "observe never signs", "message %d", i)
		reasons := unsignedBecause(&job{observe: true, hardened: true, open: map[string]bool{}}, "success", nil)
		require.Contains(t, strings.Join(reasons, ";"), "observe")
	}
}

// The server has no way to sign: its only exported fields are the hooks
// (Grant reads the verified builder grant, a statement it does not sign) and the infrastructure network names below, none of which sees a key. When P7 adds a
// signer this test must change with it, in the same diff as the observe gate
// in front of it (design note D7).
func TestJobsHoldsNoSigner(t *testing.T) {
	var exported []string
	rt := reflect.TypeFor[Jobs]()
	for i := range rt.NumField() {
		if f := rt.Field(i); f.IsExported() {
			exported = append(exported, f.Name)
		}
	}
	require.Equal(t, []string{"NewHandle", "Now", "Grant", "Hardened", "InfraNetworks"}, exported)
}

func TestOutOfOrderRequestsAreRefused(t *testing.T) {
	h := newHarness(t)
	unknown := strings.Repeat("f", 32)
	requireRefused(t, h.send("gitlab/stage_begin/script", unknown, ""), ne.RefuseRunnerJobUnknown)
	requireRefused(t, h.send("gitlab/container_bound", unknown, ""), ne.RefuseRunnerJobUnknown)

	a := begin(h, "1", "")
	requireRefused(t, h.send("gitlab/job_begin/artifactory", "", "", `"id":"123"`, `"id":"1"`), ne.RefuseRunnerJobLive)
	// A create token never issued, or issued for another job.
	requireRefused(t, h.send("gitlab/container_bound", a, ""), ne.RefuseRunnerBound)
	// A volume or network this job did not announce.
	requireRefused(t, h.send("gitlab/container_create/build", a, ""), ne.RefuseRunnerResource)
	require.IsType(t, ne.OKResult{}, h.send("gitlab/resource_create/volume", a, ""))
	require.IsType(t, ne.OKResult{}, h.send("gitlab/resource_create/network", a, ""))
	cr := h.send("gitlab/container_create/build", a, "").(ne.ContainerCreateResult)
	boundA := func(handle, cid string) any {
		return h.send("gitlab/container_bound", handle, "", `"create_token":"`+vectorHandle+`"`, `"create_token":"`+cr.CreateToken+`"`, tHex64, cid)
	}
	require.IsType(t, ne.OKResult{}, boundA(a, tHex64))
	requireRefused(t, boundA(a, tHex64b), ne.RefuseRunnerToken)

	b := begin(h, "2", "")
	// The second job's token may not be presented under the first's handle,
	// and the first job's container may not be bound to the second.
	requireRefused(t, boundA(b, tHex64b), ne.RefuseRunnerBound)
	requireRefused(t, h.send("gitlab/resource_create/volume", b, ""), ne.RefuseRunnerResource)
	require.IsType(t, ne.OKResult{}, h.send("gitlab/resource_create/volume", b, "", "runner-12-build", "b-build"))
	require.IsType(t, ne.OKResult{}, h.send("gitlab/resource_create/network", b, "", "runner-net-123", "b-net"))
	crB := h.send("gitlab/container_create/build", b, "", "runner-12-build", "b-build", "runner-net-123", "b-net").(ne.ContainerCreateResult)
	requireRefused(t, h.send("gitlab/container_bound", b, "", `"create_token":"`+vectorHandle+`"`, `"create_token":"`+crB.CreateToken+`"`), ne.RefuseRunnerContainerBound)
	// A stage naming a container bound to another job.
	requireRefused(t, h.send("gitlab/stage_begin/script", b, ""), ne.RefuseRunnerContainerBound)

	// stage_end with no stage_begin, then a stage_begin open at job_end.
	requireRefused(t, h.send("gitlab/stage_end/ok", a, ""), ne.RefuseRunnerStageState)
	require.IsType(t, ne.OKResult{}, h.send("gitlab/stage_begin/script", a, ""))
	requireRefused(t, h.send("gitlab/stage_begin/script", a, ""), ne.RefuseRunnerStageState)
	end := h.send("gitlab/job_end/failed-observe", a, ne.ModeEnforce, `"status":"failed"`, `"status":"success"`).(ne.JobEndResult)
	require.Nil(t, end.Provenance)
	require.Contains(t, end.Reason, "stage_begin and no stage_end")
	require.Contains(t, end.Reason, ne.RefuseRunnerStageState)
	requireRefused(t, h.send("gitlab/job_end/failed-observe", a, ""), ne.RefuseRunnerJobUnknown)
}

// A step_script stage the job_end lists, with no gate, costs the provenance.
func TestUngatedUserStageIsNamed(t *testing.T) {
	h := newHarness(t)
	a := begin(h, "1", "")
	end := h.send("gitlab/job_end/failed-observe", a, ne.ModeEnforce, `"status":"failed"`, `"status":"success"`).(ne.JobEndResult)
	require.Contains(t, end.Reason, "stage step_script ran user code without")
}

// Design note D5: a malformed line changes no state, so the stage_begin that
// failed to parse never opened its stage.
func TestMalformedRequestChangesNoState(t *testing.T) {
	h := newHarness(t)
	a := begin(h, "1", "")
	requireRefused(t, h.send("gitlab/stage_begin/script", a, "", `"containers"`, `"containers":[],"extra"`), ne.RefuseRunnerRequest)
	requireRefused(t, h.send("gitlab/stage_end/ok", a, ""), ne.RefuseRunnerStageState)
	requireRefused(t, h.answer([]byte("{\"v\":2,"), nil), ne.RefuseRunnerRequest)
}

// §6.5: the job token is used once and never kept, echoed or logged.
func TestJobTokenAppearsInNoAnswer(t *testing.T) {
	h := newHarness(t)
	runJob(h, -1)
	requireRefused(t, h.send("gitlab/job_begin/artifactory", "", "", `"v":2`, `"v":1`), ne.RefuseRunnerRequest)
	for _, l := range h.lines {
		require.NotContains(t, l, "glcbt-canary")
	}
}

func TestHandleExpiresAfterTimeoutAndGrace(t *testing.T) {
	h := newHarness(t)
	a := begin(h, "1", "")
	h.now = h.now.Add(3600*time.Second + handleGrace + time.Second)
	requireRefused(t, h.send("gitlab/stage_end/ok", a, ""), ne.RefuseRunnerJobUnknown)
	// The expired job's id is free again.
	begin(h, "1", "")
}

func TestWithoutAGrantNothingIsHardened(t *testing.T) {
	h := newHarness(t)
	h.s.Hardened = nil
	r := h.send("gitlab/job_begin/artifactory", "", "").(ne.JobBeginResult)
	require.False(t, r.Hardened)
	require.Equal(t, reasonNoGrant, r.Reason)
	hello := h.send("gitlab/runner_hello/full", "", "").(ne.RunnerHelloResult)
	require.False(t, hello.Hardened)
	require.Len(t, hello.ConfigSHA256, 64)
}

func TestCacheRestoreIsRefusedUntilItCanBeVerified(t *testing.T) {
	h := newHarness(t)
	a := begin(h, "1", "")
	requireRefused(t, h.send("gitlab/cache_restore", a, ""), ne.RefuseRunnerCache)
	// Codex on #15209: the refusal is on the job's record and job_end names
	// it. The restore extracted nothing, so it is not a reason to withhold
	// provenance: the reason list is the cache note plus the missing signer.
	end := h.send("gitlab/job_end/failed-observe", a, ne.ModeEnforce, `"status":"failed"`, `"status":"success"`,
		`"stages":["step_script"]`, `"stages":[]`).(ne.JobEndResult)
	require.Equal(t, reasonNoSigner+"; 1 cache restore(s) refused; the job ran cold", end.Reason)
	// An unknown handle is refused as unknown, not as a cache refusal.
	requireRefused(t, h.send("gitlab/cache_restore", strings.Repeat("f", 32), ""), ne.RefuseRunnerJobUnknown)
}

func TestJobEndSubjectDescriptors(t *testing.T) {
	h := newHarness(t)
	line := func(handle string) []byte {
		return []byte(strings.ReplaceAll(h.v["gitlab/job_end/subjects-and-cache"], vectorHandle, handle))
	}
	// Descriptors 0 and 1 are named and none were sent.
	a := begin(h, "1", "")
	requireRefused(t, h.answer(line(a), nil), ne.RefuseRunnerSubject)
	// A pipe is not a regular file.
	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _ = w.Close() }()
	f, err := os.CreateTemp(t.TempDir(), "subject")
	require.NoError(t, err)
	requireRefused(t, h.answer(line(a), []*os.File{r, f}), ne.RefuseRunnerSubject)

	b := begin(h, "2", "")
	f1, err := os.CreateTemp(t.TempDir(), "a")
	require.NoError(t, err)
	f2, err := os.CreateTemp(t.TempDir(), "b")
	require.NoError(t, err)
	end := h.answer(line(b), []*os.File{f1, f2})
	require.IsType(t, ne.JobEndResult{}, end)
	// The server closed every descriptor it was handed.
	_, err = f1.Stat()
	require.Error(t, err)
}

// A node infrastructure network is joined without resource_create, and the
// job records it; any other unannounced network is refused.
func TestInfrastructureNetwork(t *testing.T) {
	h := newHarness(t)
	h.s.InfraNetworks = map[string]bool{"ce2e-infra": true}
	a := begin(h, "1", "")
	require.IsType(t, ne.OKResult{}, h.send("gitlab/resource_create/volume", a, ""))
	requireRefused(t, h.send("gitlab/container_create/build", a, ""), ne.RefuseRunnerResource)
	require.IsType(t, ne.ContainerCreateResult{}, h.send("gitlab/container_create/build", a, "", "runner-net-123", "ce2e-infra"))
	end := h.send("gitlab/job_end/failed-observe", a, ne.ModeEnforce, `"status":"failed"`, `"status":"success"`).(ne.JobEndResult)
	require.Contains(t, end.Reason, "node infrastructure network")
}

// A shell runner's hello has no helper image; it is answered, not refused.
func TestHelloJudgesTheHelperImage(t *testing.T) {
	h := newHarness(t)
	r := h.send("gitlab/runner_hello/shell-no-helper", "", "").(ne.RunnerHelloResult)
	require.False(t, r.Hardened)
	require.Contains(t, r.Reason, "helper image is not pinned")
	r = h.send("gitlab/runner_hello/full", "", "").(ne.RunnerHelloResult)
	require.NotContains(t, r.Reason, "helper image")
}
