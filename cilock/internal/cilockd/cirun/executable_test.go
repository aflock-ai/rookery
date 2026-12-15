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

//go:build unix

package cirun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/stretchr/testify/require"
)

func digestOf(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// toolOnPath puts an executable named tool in a directory on the operator's
// PATH and returns its resolved path. The directory is writable by every
// account, as a shared toolchain or a Nix profile's can be: that is recorded,
// never refused (D-A8).
func toolOnPath(t *testing.T, r *Runner) (tool string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	tool = filepath.Join(dir, "tool")
	require.NoError(t, os.WriteFile(tool, []byte("the tool"), 0o755)) // #nosec G306 -- a test executable
	require.NoError(t, os.Chmod(dir, 0o777))                          // #nosec G302 -- the case under test
	r.Profile["PATH"] = dir + ":" + r.Profile["PATH"]
	return tool
}

// toolFile and executableRecord are the record as ci_result serves it.
type toolFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type executableRecord struct {
	Before  *toolFile `json:"before"`
	After   *toolFile `json:"after"`
	Changed *bool     `json:"changed_during_run"`
}

func runTool(t *testing.T, r *Runner, id string, argv []string, env map[string]string) executableRecord {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	job := cilockd.CIJob{RunID: id, Workdir: dir, Commit: testCommit, Request: cilockd.CIRequest{Argv: argv, Env: env}}
	require.NoError(t, r.Start(context.Background(), job))
	o := wait(t, r, id)
	require.NotNil(t, o.Executable, "the run records no executable")
	b, err := json.Marshal(o.Executable)
	require.NoError(t, err)
	var rec executableRecord
	require.NoError(t, json.Unmarshal(b, &rec))
	require.NotNil(t, rec.Changed, "the record does not say whether the tool changed: %s", b)
	return rec
}

func TestTheRunRecordsTheToolItResolvedAndItsDigest(t *testing.T) {
	r := runner(t)
	tool := toolOnPath(t, r)
	want := toolFile{Path: tool, SHA256: digestOf("the tool")}
	rec := runTool(t, r, "x1", []string{"tool", "arg"}, nil)
	require.Equal(t, &want, rec.Before)
	require.Equal(t, &want, rec.After)
	require.False(t, *rec.Changed)

	// A tool named by its absolute path, through a symlink, is recorded as
	// the file the link reaches.
	link := filepath.Join(t.TempDir(), "via-link")
	require.NoError(t, os.Symlink(tool, link))
	rec = runTool(t, r, "x2", []string{link}, nil)
	require.Equal(t, &want, rec.Before)
	require.False(t, *rec.Changed)
}

// A tool that resolves only once the run has started is recorded by the
// observation after the run, and is never shown unchanged.
func TestAToolThatAppearedDuringTheRunIsRecorded(t *testing.T) {
	r := runner(t)
	tool := toolOnPath(t, r)
	require.NoError(t, os.Remove(tool))
	rec := runTool(t, r, "appear", []string{"tool"}, map[string]string{"FAKE_MODE": "create", "FAKE_TOOL": tool})
	require.Nil(t, rec.Before)
	require.Equal(t, &toolFile{Path: tool, SHA256: digestOf("made")}, rec.After)
	require.True(t, *rec.Changed)
}

// The run names the tool, so the record holds two observations of the name:
// a tool replaced while it ran is reported, and the digest before the run is
// never replaced by the one after.
func TestAToolChangedDuringTheRunIsReported(t *testing.T) {
	for mode, after := range map[string]func(tool, other string) *toolFile{
		"rewrite": func(tool, _ string) *toolFile { return &toolFile{Path: tool, SHA256: digestOf("swapped")} },
		"relink":  func(_, other string) *toolFile { return &toolFile{Path: other, SHA256: digestOf("another tool")} },
		"remove":  func(string, string) *toolFile { return nil },
	} {
		t.Run(mode, func(t *testing.T) {
			r := runner(t)
			tool := toolOnPath(t, r)
			other := filepath.Join(filepath.Dir(tool), "other")
			require.NoError(t, os.WriteFile(other, []byte("another tool"), 0o755)) // #nosec G306 -- a test executable
			rec := runTool(t, r, "c-"+mode, []string{"tool"},
				map[string]string{"FAKE_MODE": mode, "FAKE_TOOL": tool, "FAKE_OTHER": other})
			require.Equal(t, &toolFile{Path: tool, SHA256: digestOf("the tool")}, rec.Before)
			require.Equal(t, after(tool, other), rec.After)
			require.True(t, *rec.Changed, "a %s during the run was not reported", mode)
		})
	}
}
