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

package commandrun

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/registry"
)

// Every rule below is from docs/design/commandrun-keep-arg.md; each test names
// the section it pins.

// mavenGoal is a goal the default scrub still redacts: its execution id has
// a dot, which a Maven goal the scrub keeps (redact.isMavenGoal) never has, so
// it is a scheme-less proxy value to the scrub and only a declaration keeps it.
const mavenGoal = "codex:getLatestBuild@secret.store.build"

// keepArgRun builds a command-run the way `cilock run` does: New, then the
// registered keep-arg setter (cilock/cli/run.go applies the registry setters
// by Name()).
func keepArgRun(t *testing.T, declared ...string) *CommandRun {
	t.Helper()
	a, err := attestation.ApplyAttestorOptions(Name, New(), map[string]any{keepArgOption: declared})
	if err != nil {
		t.Fatalf("keep-arg %q: %v", declared, err)
	}
	return a.(*CommandRun)
}

// redactedWithoutDeclaration is what today's scrub signs for argv.
func redactedWithoutDeclaration(argv []string) []string {
	out := slices.Clone(argv)
	redactArgv(out)
	return out
}

// The option is registered on command-run under the convention's name, so the
// CLI flag is --attestor-command-run-keep-arg ("The option"), and it is the
// verbatim array kind, not the CSV-splitting slice ("Multi-value parsing").
func TestKeepArgIsARegisteredVerbatimArrayOption(t *testing.T) {
	var found bool
	for _, opt := range attestation.AttestorOptions(Name) {
		if opt.Name() != keepArgOption {
			continue
		}
		found = true
		o, ok := opt.(*registry.ConfigOption[attestation.Attestor, []string])
		if !ok {
			t.Fatalf("keep-arg is %T, want a []string option", opt)
		}
		if !o.Verbatim() {
			t.Error("keep-arg must bind as a verbatim array: a CSV slice splits -Dmodules=a,b")
		}
	}
	if !found {
		t.Fatalf("command-run registers no %q option", keepArgOption)
	}
	if got := registry.AttestorFlagName(Name, keepArgOption); got != "attestor-command-run-keep-arg" {
		t.Errorf("flag = %q, want attestor-command-run-keep-arg", got)
	}
}

// "Match rules" 4: an empty declared string is refused at option-set time.
func TestKeepArgRefusesAnEmptyDeclaration(t *testing.T) {
	for _, declared := range [][]string{{""}, {mavenGoal, ""}} {
		if _, err := attestation.ApplyAttestorOptions(Name, New(), map[string]any{keepArgOption: declared}); err == nil {
			t.Errorf("keep-arg %q was accepted; an empty declaration hides a typo", declared)
		}
	}
}

// "Match rules" 1 and 2, and the doc's TestEveryDeclaredArgvElementIsKeptAndEveryNearMissIsRedacted.
func TestEveryDeclaredArgvElementIsKeptAndEveryNearMissIsRedacted(t *testing.T) {
	if got := redactedWithoutDeclaration([]string{mavenGoal})[0]; got == mavenGoal {
		t.Fatalf("precondition: the goal is not redacted without a declaration (%q), so this test proves nothing", got)
	}

	nearMisses := []string{
		"Codex:getLatestBuild@secret.store.build",          // case
		" codex:getLatestBuild@secret.store.build",         // leading space
		"codex:getLatestBuild@secret.store.build ",         // trailing space
		"codex:getLatestBuild@secret.store.build\t",        // tab
		"\tcodex:getLatestBuild@secret.store.build",        // leading tab
		"codex:getLatestBuild@secret.store.buil",           // prefix of the declared string
		"codex:getLatestBuild@secret.store.buildx",         // declared string is a prefix
		"xcodex:getLatestBuild@secret.store.build",         // declared string is a suffix
		"-Dgoal=codex:getLatestBuild@secret.store.build",   // substring of a larger element
		"codex:getLatestBuild@secret.store.build:8080",     // with a port
		"codex:getLatestBuild\u200b@secret.store.build",    // zero-width space
		"\uff43odex:getLatestBuild@secret.store.build",     // fullwidth letter, no normalisation
		"codex:getLatestBuild@secret.store.build\n",        // newline
		"codex:getLatestBuild@secret.store.build/",         // trailing slash
		"http://codex:getLatestBuild@secret.store.build",   // with a scheme
		"codex:getLatestBuild@secret.store.build,install",  // comma-joined with another goal
		"codex:getLatestBuild@secret.store.build install",  // space-joined with another goal
		"codex:getLatestBuild@secret.store.build\x00x",     // NUL
		"codex:getLatestBuild@@secret.store.build",         // doubled at-sign
		"codex:getLatestBuild@Secret.store.build",          // host case
		"--goal=codex:getLatestBuild@secret.store.build",   // flag value
		"'codex:getLatestBuild@secret.store.build'",        // quoted
		"codex:getLatestBuild@secret.store.build;rm -rf /", // trailing shell
	}

	argv := append([]string{"mvn", "-B", "-f", "pom.xml", "clean", mavenGoal, "install"}, nearMisses...)
	want := redactedWithoutDeclaration(argv)
	want[5] = mavenGoal

	rc := keepArgRun(t, mavenGoal)
	rc.Cmd = slices.Clone(argv)
	rc.redactRecordedCommand()

	for i := range argv {
		if rc.Cmd[i] != want[i] {
			t.Errorf("cmd[%d] %q signed as %q, want %q", i, argv[i], rc.Cmd[i], want[i])
		}
	}
	if rc.argvKept == nil || !slices.Equal(rc.argvKept.CmdIndexes, []int{5}) {
		t.Errorf("argvKept = %+v, want cmdIndexes [5]", rc.argvKept)
	}
}

// With no declaration every element redacts exactly as today, and nothing is
// recorded ("_meta.argvKept ... Absent when no string was declared").
func TestNoDeclarationRedactsAsTodayAndRecordsNothing(t *testing.T) {
	argv := []string{"mvn", "clean", mavenGoal, "https://u:p@host/x", "u:pw@proxy:3128"}
	for _, rc := range []*CommandRun{New(), keepArgRun(t)} {
		rc.Cmd = slices.Clone(argv)
		rc.redactRecordedCommand()
		if !slices.Equal(rc.Cmd, redactedWithoutDeclaration(argv)) {
			t.Errorf("cmd = %q, want %q", rc.Cmd, redactedWithoutDeclaration(argv))
		}
		if rc.argvKept != nil {
			t.Errorf("argvKept = %+v, want nil", rc.argvKept)
		}
	}
}

// A declaration keeps exactly the element it names. Every other credential-
// shaped element, including ones that share bytes with it, redacts as today
// ("Proposal": "Every other element is redacted exactly as today").
func TestKeepArgNeverUnredactsAnUndeclaredCredential(t *testing.T) {
	declared := []string{mavenGoal, "deploy:push@release.repo"}
	creds := []string{
		"https://u:p@host",
		"https://u:p@host/x",
		"http://u:my pw@proxy:3128",
		"u:pw@proxy:3128",
		"--proxy=http://u:p@h",
		"HTTPS_PROXY=u:p@proxy:3128",
		"codex:hunter2@secret.store.build",                 // same host as the declared goal
		"codex:getLatestBuild@release.repo",                // halves of two declarations
		"deploy:push@secret.store.build",                   // the other halves
		"https://codex:getLatestBuild@secret.store.build/", // declared string inside a URL
	}
	argv := append([]string{"mvn"}, creds...)
	rc := keepArgRun(t, declared...)
	rc.Cmd = slices.Clone(argv)
	rc.redactRecordedCommand()

	want := redactedWithoutDeclaration(argv)
	for i := range argv {
		if rc.Cmd[i] != want[i] {
			t.Errorf("cmd[%d] %q signed as %q, want %q", i, argv[i], rc.Cmd[i], want[i])
		}
		if i > 0 && rc.Cmd[i] == argv[i] {
			t.Errorf("cmd[%d] %q was signed unredacted", i, argv[i])
		}
	}
	if rc.argvKept == nil || len(rc.argvKept.CmdIndexes) != 0 {
		t.Errorf("argvKept = %+v, want no kept indexes", rc.argvKept)
	}
}

// A userinfo URL is kept only when it is itself declared, byte for byte
// ("Match rules" 1; "Why keeping a declared string leaks nothing new": it is
// already in cilock's own argv). It is recorded so a verifier sees it.
func TestADeclaredUserinfoURLIsKeptOnlyAsTheWholeElement(t *testing.T) {
	const declared = "https://u:p@host"
	argv := []string{"curl", declared, declared + "/", "https://u:p@host:443", "https://U:p@host", declared + " "}
	rc := keepArgRun(t, declared)
	rc.Cmd = slices.Clone(argv)
	rc.redactRecordedCommand()

	want := redactedWithoutDeclaration(argv)
	want[1] = declared
	if !slices.Equal(rc.Cmd, want) {
		t.Errorf("cmd = %q\nwant  %q", rc.Cmd, want)
	}
	if rc.argvKept == nil || !slices.Equal(rc.argvKept.CmdIndexes, []int{1}) {
		t.Errorf("argvKept = %+v, want cmdIndexes [1]", rc.argvKept)
	}
}

// "Match rules" 3: the env-value mask runs first and the keep test reads its
// output, so a declaration cannot sign a secret that lives in the environment.
// Nor can the record of the declaration: _meta.argvKept.declared is masked
// too, whether or not an element matched. The whole signed predicate is read,
// not only cmd.
func TestKeepArgCannotUnmaskAnEnvironmentSecret(t *testing.T) {
	const secret = "FAKEsecret-abcdef0123456789"
	t.Setenv("MY_API_TOKEN", secret)

	for _, declared := range []string{
		secret, // equals the value
		"codex:" + secret + "@secret.store.build", // contains it
		"https://u:" + secret + "@host",           // contains it, in userinfo
	} {
		for _, argv := range [][]string{
			{"mvn", declared},  // an element matches the declaration
			{"mvn", "install"}, // nothing matches: the declaration alone is recorded
		} {
			rc := keepArgRun(t, declared, mavenGoal)
			rc.Cmd = slices.Clone(argv)
			rc.redactRecordedCommand()
			body, err := json.Marshal(rc)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(body), secret) {
				t.Errorf("declared %q, argv %q: the env secret was signed: %s", declared, argv, body)
			}
			if msg := commandForMessage(argv, rc.keepArgs); strings.Contains(msg, secret) {
				t.Errorf("declared %q: the env secret reached the exit message: %s", declared, msg)
			}
			if rc.argvKept == nil || len(rc.argvKept.CmdIndexes) != 0 || len(rc.argvKept.Declared) != 2 {
				t.Errorf("declared %q: argvKept = %+v, want two masked declarations and no kept indexes", declared, rc.argvKept)
			}
		}
	}
}

// "Multi-value parsing": two declarations are both honoured, one carrying a
// comma; and a repeated declaration is one entry ("declared: every string the
// operator declared, sorted").
func TestTwoDeclarationsIncludingACommaAndADuplicateAreAllHonoured(t *testing.T) {
	const comma = "a:b,c@host"
	rc := keepArgRun(t, mavenGoal, comma, mavenGoal)
	argv := []string{"mvn", comma, mavenGoal}
	rc.Cmd = slices.Clone(argv)
	rc.redactRecordedCommand()

	if redactedWithoutDeclaration([]string{comma})[0] == comma {
		t.Fatalf("precondition: %q is not redacted without a declaration", comma)
	}
	if !slices.Equal(rc.Cmd, argv) {
		t.Errorf("cmd = %q, want %q", rc.Cmd, argv)
	}
	if want := []string{comma, mavenGoal}; rc.argvKept == nil || !slices.Equal(rc.argvKept.Declared, want) {
		t.Fatalf("declared = %+v, want %q", rc.argvKept, want)
	}
	if !slices.Equal(rc.argvKept.CmdIndexes, []int{1, 2}) {
		t.Errorf("cmdIndexes = %v, want [1 2]", rc.argvKept.CmdIndexes)
	}
}

// "Match rules" 5: a declaration the scrub would not have changed is a no-op
// but is recorded; cmdIndexes lists only where the scrub would have changed
// the element.
func TestANoOpDeclarationIsRecordedButNotIndexed(t *testing.T) {
	rc := keepArgRun(t, "install", "never-present")
	rc.Cmd = []string{"mvn", "install"}
	rc.redactRecordedCommand()
	if rc.argvKept == nil || !slices.Equal(rc.argvKept.Declared, []string{"install", "never-present"}) {
		t.Fatalf("argvKept = %+v", rc.argvKept)
	}
	if len(rc.argvKept.CmdIndexes) != 0 {
		t.Errorf("cmdIndexes = %v, want none", rc.argvKept.CmdIndexes)
	}
}

// "Where it applies": traced cmdlines[] stay redacted in v1 and the record
// says so; stdout/stderr are unchanged.
func TestTracedCmdlinesStayRedactedAndTheRecordSaysSo(t *testing.T) {
	rc := keepArgRun(t, mavenGoal)
	rc.Cmd = []string{"mvn", mavenGoal}
	rc.Processes = []ProcessInfo{{ProcessID: 1, Cmdline: procCmdline("mvn\x00" + mavenGoal + "\x00")}}
	rc.redactRecordedCommand()

	if strings.Contains(rc.Processes[0].Cmdline, mavenGoal) {
		t.Errorf("cmdlines[] kept the goal: %q", rc.Processes[0].Cmdline)
	}
	if rc.argvKept == nil || rc.argvKept.Cmdlines != "redacted" {
		t.Errorf("argvKept = %+v, want cmdlines \"redacted\"", rc.argvKept)
	}
	if got := redactOutput("[INFO] " + mavenGoal); strings.Contains(got, mavenGoal) {
		t.Errorf("stdout scrub changed: %q", got)
	}
}

// "Where it applies": the exit message follows the same rule as cmd.
func TestExitMessageKeepsTheDeclaredElementOnly(t *testing.T) {
	rc := keepArgRun(t, mavenGoal)
	rc.Cmd = []string{"mvn", mavenGoal, "u:pw@proxy:3128"}
	err := rc.exitOutcome(1, nil)
	if !attestation.IsDetectionError(err) {
		t.Fatalf("exitOutcome = %v, want a DetectionError", err)
	}
	if !strings.Contains(err.Error(), mavenGoal) {
		t.Errorf("exit message lost the declared goal: %s", err)
	}
	if strings.Contains(err.Error(), "u:pw@") {
		t.Errorf("exit message signed an undeclared credential: %s", err)
	}
}

// "Option A": _meta.argvKept round-trips under command-run/v0.2 and is absent
// from the bytes when nothing was declared.
func TestArgvKeptRoundTripsAndIsAbsentWhenNothingWasDeclared(t *testing.T) {
	rc := keepArgRun(t, mavenGoal, "install")
	rc.Cmd = []string{"mvn", "clean", mavenGoal, "install"}
	rc.redactRecordedCommand()

	body, err := json.Marshal(rc)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Meta struct {
			Version  string          `json:"version"`
			ArgvKept json.RawMessage `json:"argvKept"`
		} `json:"_meta"`
		Cmd []string `json:"cmd"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatal(err)
	}
	if wire.Meta.Version != "v0.2" {
		t.Errorf("_meta.version = %q, want v0.2 (option A: no bump)", wire.Meta.Version)
	}
	if got, want := string(wire.Meta.ArgvKept), `{"declared":["codex:getLatestBuild@secret.store.build","install"],"cmdIndexes":[2],"cmdlines":"redacted"}`; got != want {
		t.Errorf("_meta.argvKept = %s\nwant             %s", got, want)
	}
	if wire.Cmd[2] != mavenGoal {
		t.Errorf("cmd[2] = %q, want the goal", wire.Cmd[2])
	}

	var back CommandRun
	if err := json.Unmarshal(body, &back); err != nil {
		t.Fatal(err)
	}
	if back.argvKept == nil || !slices.Equal(back.argvKept.Declared, rc.argvKept.Declared) ||
		!slices.Equal(back.argvKept.CmdIndexes, rc.argvKept.CmdIndexes) || back.argvKept.Cmdlines != "redacted" {
		t.Errorf("round trip: argvKept = %+v, want %+v", back.argvKept, rc.argvKept)
	}

	plain := New()
	plain.Cmd = []string{"mvn", "clean", mavenGoal}
	plain.redactRecordedCommand()
	plainBody, err := json.Marshal(plain)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plainBody), "argvKept") {
		t.Errorf("argvKept present with nothing declared: %s", plainBody)
	}
}
