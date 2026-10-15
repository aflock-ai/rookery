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

package options

import (
	"strings"
	"testing"
)

// #12581: CI detection is one function, and every provider the issue names
// (and the common others) selects CI. A CI variable set to an explicit false
// does not.
func TestDetectCI(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want bool
	}{
		{"empty environment", nil, false},
		{"CI=true", map[string]string{"CI": "true"}, true},
		{"CI=TRUE", map[string]string{"CI": "TRUE"}, true},
		{"CI=1", map[string]string{"CI": "1"}, true},
		{"CI=false", map[string]string{"CI": "false"}, false},
		{"CI=0", map[string]string{"CI": "0"}, false},
		{"CI empty", map[string]string{"CI": ""}, false},
		{"Jenkins", map[string]string{"JENKINS_URL": "https://jenkins.example/"}, true},
		{"GitHub Actions", map[string]string{"GITHUB_ACTIONS": "true"}, true},
		{"GitLab CI", map[string]string{"GITLAB_CI": "true"}, true},
		{"Buildkite", map[string]string{"BUILDKITE": "true"}, true},
		{"CircleCI", map[string]string{"CIRCLECI": "true"}, true},
		{"Azure Pipelines", map[string]string{"TF_BUILD": "True"}, true},
		{"TeamCity", map[string]string{"TEAMCITY_VERSION": "2025.03"}, true},
		{"AWS CodeBuild", map[string]string{"CODEBUILD_BUILD_ID": "proj:1"}, true},
		{"Bitbucket Pipelines", map[string]string{"BITBUCKET_BUILD_NUMBER": "7"}, true},
		{"Travis", map[string]string{"TRAVIS": "true"}, true},
		{"Jenkins wins over CI=false", map[string]string{"CI": "false", "JENKINS_URL": "http://j/"}, true},
		{"unrelated vars", map[string]string{"HOME": "/home/u", "TERM": "xterm"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DetectCI(envOf(tc.env)); got != tc.want {
				t.Fatalf("DetectCI(%v) = %v, want %v", tc.env, got, tc.want)
			}
		})
	}
}

// #12581: the flag wins, then CILOCK_SUMMARY, then the environment default
// (short in CI, full interactively). A value outside full|short|none is an
// error from either source, never a silent fallback.
func TestResolveSummaryMode(t *testing.T) {
	cases := []struct {
		name    string
		flag    string
		changed bool
		env     map[string]string
		want    SummaryMode
		wantErr bool
	}{
		{name: "interactive default", want: SummaryFull},
		{name: "CI default", env: map[string]string{"CI": "true"}, want: SummaryShort},
		{name: "Jenkins default", env: map[string]string{"JENKINS_URL": "http://j/"}, want: SummaryShort},
		{name: "flag full beats CI", flag: "full", changed: true, env: map[string]string{"CI": "true"}, want: SummaryFull},
		{name: "flag none", flag: "none", changed: true, want: SummaryNone},
		{name: "flag beats env", flag: "short", changed: true, env: map[string]string{SummaryEnv: "none"}, want: SummaryShort},
		{name: "env full beats CI", env: map[string]string{SummaryEnv: "full", "CI": "true"}, want: SummaryFull},
		{name: "env none interactive", env: map[string]string{SummaryEnv: "none"}, want: SummaryNone},
		{name: "env is case-insensitive", env: map[string]string{SummaryEnv: " Short "}, want: SummaryShort},
		{name: "unchanged flag default ignored", flag: "full", env: map[string]string{"CI": "true"}, want: SummaryShort},
		{name: "bad flag", flag: "quiet", changed: true, wantErr: true},
		{name: "bad env", env: map[string]string{SummaryEnv: "off"}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveSummaryMode(tc.flag, tc.changed, envOf(tc.env))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want error, got %q", got)
				}
				if !strings.Contains(err.Error(), SummaryEnv) {
					t.Fatalf("error should name %s: %v", SummaryEnv, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// #12581: the short summary is at most two lines and carries the step, the
// verdict, where the evidence went, and the tracer with its coverage gaps.
func TestWriteShortSummary(t *testing.T) {
	s := &RunSummary{
		Step:           "build",
		Signer:         "file",
		OutFile:        "out.json",
		WrappedCommand: &WrappedCommand{ExitCode: 0},
		Attestors: []AttestorOutcome{
			{Name: "git", Status: AttestorStatusRan},
			{Name: "sbom", Status: AttestorStatusFailed, Detail: "boom"},
		},
		TraceCoverage: &TraceCoverageSummary{Tracer: "ebpf", Gaps: []string{"exec-fd"}},
	}
	var b strings.Builder
	s.WriteShort(&b, false, "")
	out := b.String()
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) > 2 {
		t.Fatalf("short summary is %d lines, want <= 2:\n%s", len(lines), out)
	}
	for _, want := range []string{"build", "ok", "command exit 0", "out.json", "sbom failed", "ebpf", "PARTIAL", "exec-fd", "--summary full"} {
		if !strings.Contains(out, want) {
			t.Errorf("short summary missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "to reach") || strings.Contains(out, "cilock run summary:") {
		t.Fatalf("short summary carries full-summary content:\n%s", out)
	}

	b.Reset()
	s.WrappedCommand.ExitCode = 3
	s.TraceCoverage = &TraceCoverageSummary{Tracer: "ptrace", Complete: true}
	s.Uploaded, s.Gitoid, s.OutFile = true, "abc123", ""
	s.WriteShort(&b, true, "")
	out = b.String()
	if n := strings.Count(out, "\n"); n != 1 {
		t.Fatalf("complete trace should fit one line, got %d:\n%s", n, out)
	}
	for _, want := range []string{"FAILED", "command exit 3", "gitoid abc123", "ptrace complete"} {
		if !strings.Contains(out, want) {
			t.Errorf("short summary missing %q:\n%s", want, out)
		}
	}

	b.Reset()
	s.Uploaded, s.Gitoid = false, ""
	s.WriteShort(&b, false, "run: cilock login")
	if out = b.String(); !strings.Contains(out, "NOT uploaded") || !strings.Contains(out, "cilock login") {
		t.Fatalf("not-uploaded hint must fold into the short line:\n%s", out)
	}

	b.Reset()
	s.WrappedCommand.ExitCode = 127
	s.WriteShort(&b, true, "")
	if out = b.String(); !strings.Contains(out, CommandExitHint(127)) {
		t.Fatalf("the could-not-run hint must survive the short line:\n%s", out)
	}

	b.Reset()
	s.Step = "x\x1b[31m"
	s.WriteShort(&b, false, "")
	if strings.ContainsRune(b.String(), '\x1b') {
		t.Fatalf("step must be sanitized: %q", b.String())
	}
}
