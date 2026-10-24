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
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// §6.5: the job token never reaches a log. It is removed, not redacted, so
// neither its value nor its length is written, and a key named twice cannot
// smuggle a second copy past the removal.
func TestCallLogNeverWritesTheJobToken(t *testing.T) {
	h := newHarness(t)
	var buf bytes.Buffer
	l := &CallLog{w: &buf, now: func() time.Time { return time.Unix(0, 0) }}
	jb := h.v["gitlab/job_begin/artifactory"]
	twice := strings.Replace(jb, `"job_token":"glcbt-canary"`, `"job_token":"glcbt-canary","job_token":"glcbt-canary2"`, 1)
	// A key can carry the token too: the refusal must not echo it.
	asKey := strings.Replace(jb, `"executor"`, `"glcbt-canary":1,"executor"`, 1)
	// Codex on #15216: nor in the type or stage of a line that does not parse.
	inType := `{"v":2,"type":"glcbt-canary","job_token":"glcbt-canary"}`
	inStage := strings.Replace(h.v["gitlab/stage_end/ok"], `"stage":"step_script"`, `"stage":"glcbt-canary","x":1`, 1)
	for _, line := range []string{jb, twice, asKey, inType, inStage, `{"job_token":"glcbt-canary"`} {
		l.record(4242, []byte(line), h.s.Handle(Request{Line: []byte(line)}), nil)
	}
	require.NotContains(t, buf.String(), "glcbt-canary")
	require.NotContains(t, buf.String(), "job_token")
	var first map[string]any
	require.NoError(t, json.Unmarshal(bytes.SplitN(buf.Bytes(), []byte("\n"), 2)[0], &first))
	require.Equal(t, "job_begin", first["type"])
	require.Equal(t, map[string]any{"pid": float64(4242)}, first["peer"])
	require.Equal(t, "job_begin_result", first["response"].(map[string]any)["type"])
}

func TestCallLogIsCreatedOwnerOnlyAndNeverReused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "calls.jsonl")
	_, c, err := OpenCallLog(path)
	require.NoError(t, err)
	require.NoError(t, c.Close())
	st, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	_, _, err = OpenCallLog(path)
	require.Error(t, err)
}

func TestReadEnrollment(t *testing.T) {
	write := func(dir, name, body string) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600))
	}
	ok := t.TempDir()
	write(ok, "gitlab-runner.service.json", `{"unit":"gitlab-runner.service"}`)
	e, err := ReadEnrollment(ok)
	require.NoError(t, err)
	require.Equal(t, "gitlab-runner.service", e.Unit)

	for name, files := range map[string]map[string]string{
		"none":            {},
		"two":             {"a.service.json": `{"unit":"a.service"}`, "b.service.json": `{"unit":"b.service"}`},
		"unknown member":  {"a.service.json": `{"unit":"a.service","grant":"x"}`},
		"name mismatch":   {"a.service.json": `{"unit":"b.service"}`},
		"not a service":   {"a.socket.json": `{"unit":"a.socket"}`},
		"path in unit":    {"x.service.json": `{"unit":"../x.service"}`},
		"trailing object": {"a.service.json": `{"unit":"a.service"}{}`},
		"trailing ]":      {"a.service.json": `{"unit":"a.service"}]`},
		"trailing }":      {"a.service.json": `{"unit":"a.service"}}`},
	} {
		dir := t.TempDir()
		for n, b := range files {
			write(dir, n, b)
		}
		_, err := ReadEnrollment(dir)
		require.Error(t, err, name)
	}
}
