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
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStepPathPlacesRelativePathsInTheWorkingDirectory(t *testing.T) {
	wd := filepath.Join(string(filepath.Separator), "work", "project")
	for _, c := range []struct{ in, want string }{
		{"profile", filepath.Join(wd, "profile")},
		{"./ci/nix.conf", filepath.Join(wd, "ci", "nix.conf")},
		{"../sibling", filepath.Join(string(filepath.Separator), "work", "sibling")},
		{".", wd},
	} {
		got, ok := stepPath(wd, c.in)
		require.True(t, ok, c.in)
		require.Equal(t, c.want, got, c.in)
	}
}

func TestStepPathLeavesAbsolutePathsAlone(t *testing.T) {
	abs := filepath.Join(string(filepath.Separator), "nix", "var", "nix", "profiles", "default")
	got, ok := stepPath("", abs)
	require.True(t, ok, "an absolute path needs no working directory")
	require.Equal(t, abs, got)

	got, ok = stepPath(filepath.Join(string(filepath.Separator), "work"), abs+string(filepath.Separator)+".")
	require.True(t, ok)
	require.Equal(t, abs, got)
}

func TestStepPathRefusesToGuessTheLaunchDirectory(t *testing.T) {
	_, ok := stepPath("", "profile")
	require.False(t, ok, "a relative path with no working directory has no answer")
}
