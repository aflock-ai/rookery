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

// jade:ring local

package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// The serve role is selected by the exact first token and nothing else
// (cilock-d.md §3.2 step 2). Every row that is not exactly "-d" first must
// fall through to Cobra, including the ones that contain a "-d" later.
func TestIsDaemonInvocationExactFirstToken(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"-d"}, true},
		{[]string{"-d", "--user"}, true},
		{[]string{"-d", "run"}, true}, // selected, then refused by RunDaemon
		{nil, false},
		{[]string{}, false},
		{[]string{"run", "-d", ".", "--", "true"}, false},
		{[]string{"policy", "prove", "-d", "."}, false},
		{[]string{"daemon", "-d"}, false},
		{[]string{"--d"}, false},
		{[]string{"-dx"}, false},
		{[]string{"-d=1"}, false},
		{[]string{"--daemon"}, false},
		{[]string{" -d"}, false},
	}
	for _, c := range cases {
		if got := IsDaemonInvocation(c.args); got != c.want {
			t.Errorf("IsDaemonInvocation(%q) = %v, want %v", c.args, got, c.want)
		}
	}
}

// `cilock -d` followed by anything other than its own flags exits 2 with the
// §3.1 sentence and starts nothing.
func TestRunDaemonRefusesAnythingButItsOwnFlags(t *testing.T) {
	for _, rest := range [][]string{
		{"run"},
		{"run", "--", "true"},
		{"status"},
		{"--user", "status"},
		{"--workingdir", "."},
		{"-x"},
		{"--", "anything"},
		{"--listen"}, // missing value
		{"--help"},
		{"-h"},
	} {
		var stderr bytes.Buffer
		code := RunDaemon(context.Background(), rest, &stderr)
		if code != 2 {
			t.Errorf("cilock -d %q: exit %d, want 2", rest, code)
		}
		msg := stderr.String()
		if !strings.Contains(msg, "-d runs the signing service and takes no subcommand") ||
			!strings.Contains(msg, "cilock daemon <verb>") {
			t.Errorf("cilock -d %q: stderr %q does not carry the §3.1 refusal", rest, msg)
		}
		if strings.Contains(msg, "not in this version") {
			t.Errorf("cilock -d %q reached the serve role: %q", rest, msg)
		}
	}
}

// Bare `cilock -d` and its own flags reach the serve role, which in this
// release says it is not here and exits 2 (cilock-d.md §8.2, D0).
func TestRunDaemonServeRoleNotInThisVersion(t *testing.T) {
	for _, rest := range [][]string{
		{},
		{"--user"},
		{"--listen", "127.0.0.1:7718", "--user"},
		{"--listen=127.0.0.1:7717"},
	} {
		var stderr bytes.Buffer
		code := RunDaemon(context.Background(), rest, &stderr)
		if code != 2 {
			t.Errorf("cilock -d %q: exit %d, want 2", rest, code)
		}
		if !strings.Contains(stderr.String(), "the signing service is not in this version of cilock") {
			t.Errorf("cilock -d %q: stderr %q, want the not-in-this-version line", rest, stderr.String())
		}
	}
}

// Proof 1 of D0: `cilock run -d . -- true` still means --workingdir. The
// dispatch never selects it, and Cobra parses -d as run's workingdir.
func TestRunDashDStillMeansWorkingdir(t *testing.T) {
	args := []string{"run", "-d", ".", "--", "true"}
	if IsDaemonInvocation(args) {
		t.Fatalf("cilock %q selected the serve role", args)
	}
	root := New()
	cmd, rest, err := root.Find(args)
	if err != nil {
		t.Fatalf("find run: %v", err)
	}
	if cmd.Name() != "run" {
		t.Fatalf("resolved %q, want run", cmd.Name())
	}
	if err := cmd.ParseFlags(rest); err != nil {
		t.Fatalf("parse run flags: %v", err)
	}
	wd, err := cmd.Flags().GetString("workingdir")
	if err != nil {
		t.Fatalf("workingdir flag: %v", err)
	}
	if wd != "." {
		t.Fatalf("run -d . parsed workingdir %q, want \".\"", wd)
	}
	if got := cmd.Flags().Args(); len(got) != 1 || got[0] != "true" {
		t.Fatalf("run -d . -- true left args %q, want [true]", got)
	}
}

// Proof 2 of D0: a persistent -d on the root collides with run's -d shorthand
// and Cobra panics when it merges the flag sets. That is why the serve role is
// dispatched in main() on the exact first token instead of as a root flag.
func TestPersistentDaemonShorthandPanics(t *testing.T) {
	root := New()
	root.PersistentFlags().BoolP("daemon", "d", false, "would-be serve role")
	run, _, err := root.Find([]string{"run"})
	if err != nil {
		t.Fatalf("find run: %v", err)
	}
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("a persistent -d merged into run without a panic; the §3.2 rationale no longer holds")
		}
		if !strings.Contains(strings.ToLower(toString(r)), "shorthand") {
			t.Fatalf("panic %v is not the shorthand collision", r)
		}
	}()
	_ = run.ParseFlags(nil)
}

func toString(v any) string {
	switch s := v.(type) {
	case string:
		return s
	case error:
		return s.Error()
	default:
		return ""
	}
}
