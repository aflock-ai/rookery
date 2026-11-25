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

package nix

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func writeConf(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

func paths(srcs []ConfFile) []string {
	out := make([]string, 0, len(srcs))
	for _, s := range srcs {
		out = append(out, s.Path)
	}
	return out
}

type nv struct{ Name, Value string }

// linesOf are the recorded lines written in the input at path, in order.
func linesOf(tr Trust, path string) []nv {
	var out []nv
	for _, l := range tr.Lines {
		if tr.Sources[l.Source].Path == path {
			out = append(out, nv{l.Name, l.Value})
		}
	}
	return out
}

// quietEnv is an environment in which no real Nix configuration or profile is
// seen, so the tests give the same answer on a host that runs Nix.
// unset, as a value in quietEnv's extra map, removes the variable: set to nothing is not unset.
const unset = "\x00unset"

func quietEnv(t *testing.T, extra map[string]string) lookupFunc {
	m := map[string]string{
		"XDG_CONFIG_HOME": t.TempDir(),
		"XDG_CONFIG_DIRS": t.TempDir(),
	}
	for k, v := range extra {
		m[k] = v
	}
	for k, v := range m {
		if v == unset {
			delete(m, k)
		}
	}
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

// trustAt reads the configuration with sys as the system directory and no variable redirecting it.
func trustAt(t *testing.T, sys string, extra map[string]string) (Trust, []string) {
	t.Helper()
	return readTrust(quietEnv(t, extra), sys, t.TempDir())
}

// trustAtWD is trustAt with the step's working directory named.
func trustAtWD(t *testing.T, sys, wd string, extra map[string]string) (Trust, []string) {
	t.Helper()
	return readTrust(quietEnv(t, extra), sys, wd)
}
