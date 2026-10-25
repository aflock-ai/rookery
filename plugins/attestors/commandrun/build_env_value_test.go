// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package commandrun

import "testing"

// The fanotify handler is told the build's $TMPDIR, from the environment
// the command gets, not cilock's (#15568): a set Env is read with exec's
// last-wins rule, and a nil Env means the command inherits cilock's.
func TestBuildEnvValueReadsTheCommandsEnvironment(t *testing.T) {
	t.Setenv("TMPDIR", "/cilock/tmp")
	for _, c := range []struct {
		env  []string
		want string
	}{
		{nil, "/cilock/tmp"},
		{[]string{}, ""},
		{[]string{"PATH=/bin", "TMPDIR=/build/tmp"}, "/build/tmp"},
		{[]string{"TMPDIR=/first", "TMPDIRX=/no", "TMPDIR=/last"}, "/last"},
		{[]string{"TMPDIR"}, ""},
	} {
		if got := buildEnvValue(c.env, "TMPDIR"); got != c.want {
			t.Errorf("buildEnvValue(%q) = %q, want %q", c.env, got, c.want)
		}
	}
}
