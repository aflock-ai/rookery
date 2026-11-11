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

//go:build darwin

// jade:ring local

package commandrun

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// Dependency caches that exist become read scopes; missing ones, the
// workspace itself, and roots nested in another root do not.
func TestDependencyReadRoots(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	home := filepath.Join(base, "home")
	ws := filepath.Join(base, "ws")
	for _, d := range []string{".m2", ".npm", "go/pkg/mod", "custom-gomod"} {
		require.NoError(t, os.MkdirAll(filepath.Join(home, d), 0o755))
	}
	require.NoError(t, os.MkdirAll(ws, 0o755))
	env := map[string]string{
		"HOME":       home,
		"GOMODCACHE": filepath.Join(home, "custom-gomod"),
		"GOPATH":     filepath.Join(home, "go"),
		"JAVA_HOME":  filepath.Join(base, "absent-jdk"),
		"GOROOT":     ws, // the workspace itself is never a dependency root
	}
	got := dependencyReadRoots(func(k string) string { return env[k] }, ws)
	require.ElementsMatch(t, []string{
		filepath.Join(home, ".m2"), filepath.Join(home, ".npm"),
		filepath.Join(home, "go/pkg/mod"), filepath.Join(home, "custom-gomod"),
	}, got)
}

// A read under a dependency root is digested through that root, never with
// retained text; a path outside every scope is refused.
func TestDependencyReadSnapshot(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	ws, dep := filepath.Join(base, "ws"), filepath.Join(base, "dep")
	require.NoError(t, os.MkdirAll(ws, 0o755))
	require.NoError(t, os.MkdirAll(dep, 0o755))
	jar := filepath.Join(dep, "lib.jar")
	require.NoError(t, os.WriteFile(jar, []byte("jar bytes"), 0o600))
	for _, content := range []bool{false, true} {
		s := &sandboxSession{}
		require.NoError(t, s.configureReadCapture([]darwinReadConfig{{enabled: true, captureContent: content, workdir: ws}}))
		r, err := os.OpenRoot(dep)
		require.NoError(t, err)
		s.readCapture.deps = append(s.readCapture.deps, readScopeRoot{dir: dep, root: r})
		got := s.readCapture.snapshot(jar)
		require.Equal(t, "digest-at-collector-open", got.Status)
		require.NotEmpty(t, got.Digest)
		require.Empty(t, got.Content, "dependency reads never retain text")
		require.Equal(t, "outside-workspace", s.readCapture.snapshot(filepath.Join(base, "elsewhere")).Status)
		s.closeReadCapture()
	}
}
