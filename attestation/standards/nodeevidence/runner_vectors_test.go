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

package nodeevidence

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type runnerVector struct {
	Name   string `json:"name"`
	Accept bool   `json:"accept"`
	Code   string `json:"code"`
	Line   string `json:"line"`
	Note   string `json:"note"`
}

func loadRunnerVectors(t *testing.T) []runnerVector {
	t.Helper()
	b, err := os.ReadFile("testdata/runner_vectors.json")
	require.NoError(t, err)
	var f struct {
		Description string         `json:"description"`
		Vectors     []runnerVector `json:"vectors"`
	}
	require.NoError(t, json.Unmarshal(b, &f))
	require.NotEmpty(t, f.Vectors)
	return f.Vectors
}

// The vectors are the shared contract with the runner forks (design note
// D6): every accept row is a fork encoder's output and must parse, and every
// refuse row must be refused before any state could change.
func TestRunnerVectors(t *testing.T) {
	seen := map[string]bool{}
	for _, v := range loadRunnerVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			require.False(t, seen[v.Name], "duplicate vector name")
			seen[v.Name] = true
			msg, err := readRunner(t, v.Line)
			if !v.Accept {
				require.Error(t, err, v.Note)
				require.Equal(t, RefuseRunnerRequest, v.Code)
				return
			}
			require.NoError(t, err, v.Note)
			// Re-encoding the typed message gives back exactly the members the
			// fork sent, so neither side has a member the other lacks.
			again, err := json.Marshal(msg)
			require.NoError(t, err)
			var want, got any
			require.NoError(t, json.Unmarshal([]byte(v.Line), &want))
			require.NoError(t, json.Unmarshal(again, &got))
			require.Equal(t, want, got)
		})
	}
}

// Every message type the reader knows has at least one accepted vector, so a
// type added to the reader without a vector the forks can check fails here.
func TestRunnerVectorsCoverEveryRequestType(t *testing.T) {
	covered := map[string]bool{}
	for _, v := range loadRunnerVectors(t) {
		if !v.Accept {
			continue
		}
		var head struct {
			Type string `json:"type"`
		}
		require.NoError(t, json.Unmarshal([]byte(v.Line), &head))
		covered[head.Type] = true
	}
	for typ := range runnerRequestTypes {
		require.True(t, covered[typ], "no accepted vector for %s", typ)
	}
}

// A member absent at any depth is refused, not decoded to its zero value.
// The walk is generic, so every required member of every accepted vector is
// removed in turn and each removal must be refused.
func TestRunnerRequestRefusesEveryAbsentRequiredMember(t *testing.T) {
	for _, v := range loadRunnerVectors(t) {
		if !v.Accept {
			continue
		}
		var tree any
		require.NoError(t, json.Unmarshal([]byte(v.Line), &tree))
		for _, path := range memberPaths(tree, "") {
			if optionalMember(path) {
				continue
			}
			cut := removeAt(tree, strings.Split(path, "/")[1:])
			line, err := json.Marshal(cut)
			require.NoError(t, err)
			_, err = readRunner(t, string(line))
			require.Error(t, err, "%s without %s", v.Name, path)
		}
	}
}

// optionalMember is a member the wire allows to be absent (omitempty), or a
// member inside definition, which the reader keeps as opaque JSON.
// Removing a member from a oneof (fd or digest, script or steps) is refused
// by Check, so those are not listed. Inside infrastructure, cache and
// artifactory are pointers without omitempty: null is allowed, absence is not.
func optionalMember(path string) bool {
	parts := strings.Split(path, "/")[1:]
	leaf := parts[len(parts)-1]
	switch {
	case path == "/artifactory": // job_begin, omitted when no token was minted
		return true
	case path == "/pool_container_id" || path == "/run_id_hint": // gh_job_begin, gh_job_end
		return true
	case leaf == "masked" && len(parts) == 3 && parts[0] == "variables":
		return true
	case leaf == "cache" && len(parts) == 3 && parts[0] == "subjects":
		return true
	case (leaf == "docker" || leaf == "infrastructure") && len(parts) == 4 && parts[1] == "runners":
		return true
	}
	return strings.Contains(path, "/definition/") || strings.Contains(path, "/feature_flags/") ||
		strings.Contains(path, "/digest/")
}

func memberPaths(n any, at string) []string {
	var out []string
	switch x := n.(type) {
	case map[string]any:
		for k, v := range x {
			p := at + "/" + k
			out = append(out, p)
			out = append(out, memberPaths(v, p)...)
		}
	case []any:
		for i, v := range x {
			out = append(out, memberPaths(v, at+"/"+itoa(i))...)
		}
	}
	return out
}

func removeAt(n any, path []string) any {
	switch x := n.(type) {
	case map[string]any:
		c := map[string]any{}
		for k, v := range x {
			c[k] = v
		}
		if len(path) == 1 {
			delete(c, path[0])
			return c
		}
		c[path[0]] = removeAt(x[path[0]], path[1:])
		return c
	case []any:
		c := append([]any(nil), x...)
		i := atoi(path[0])
		c[i] = removeAt(x[i], path[1:])
		return c
	}
	return n
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func atoi(s string) int {
	var i int
	_ = json.Unmarshal([]byte(s), &i)
	return i
}
