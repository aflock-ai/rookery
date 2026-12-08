// jade:ring local

package pinnedargv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/invopop/jsonschema"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/redact"
	"github.com/open-policy-agent/opa/ast"
	"github.com/stretchr/testify/require"
)

// Every fixture is written from the skeleton in
// docs/design/custom-policy-refusal-remedy.md section 3a, never copied from the
// acceptance evidence, which carries a tenant's roots and functionaries.

var pinWant = []string{"go", "test", "./..."}

// pinModule has the acceptance release's command-run shape: the list K, the
// guard G, a CMD-GUARD, the PIN, and two OTHER rules on the exit code.
func pinModule(list string) string {
	return "package hugo_tests\n\nexpected := " + list + `

readable_cmd {
	is_array(input.cmd)
}

readable_exit {
	is_number(input.exitcode)
}

deny[msg] {
	not readable_cmd
	msg := "command-run cmd is not a list"
}

deny[msg] {
	not readable_exit
	msg := "command-run exitcode is not a number"
}

deny[msg] {
	readable_cmd
	input.cmd != expected
	msg := sprintf("ran %v, the step requires %v", [input.cmd, expected])
}

deny[msg] {
	readable_exit
	input.exitcode != 0
	msg := sprintf("exited %v", [input.exitcode])
}
`
}

// pinHead and pinRule build the small modules of the refusal table.
const (
	pinHead = "package pin\n\nexpected := [\"go\", \"test\", \"./...\"]\n\nreadable_cmd { is_array(input.cmd) }\n\n"
	pinRule = "deny[msg] { readable_cmd; input.cmd != expected; msg := \"wrong command\" }\n"
)

// pinGitModule sits on the step's git entry and reads input whole, so a
// recogniser that read every entry's modules, not only command-run's, refuses.
const pinGitModule = "package hugo_git\n\ndeny[msg] {\n\tx := input\n\tx.commithashverified == false\n\tmsg := \"not verified clean\"\n}\n"

func pinStep(modules ...string) policy.Step {
	rego := make([]policy.RegoPolicy, 0, len(modules))
	for i, m := range modules {
		rego = append(rego, policy.RegoPolicy{Name: fmt.Sprintf("cmd-%d.rego", i), Module: []byte(m)})
	}
	return policy.Step{Name: "tests", Attestations: []policy.Attestation{
		{Type: "https://aflock.ai/attestations/git/v0.1", RegoPolicies: []policy.RegoPolicy{{Name: "git.rego", Module: []byte(pinGitModule)}}},
		{Type: "https://aflock.ai/attestations/environment/v0.1"},
		{Type: commandRunV02, RegoPolicies: rego},
	}}
}

func regoList(argv []string) string {
	b, err := json.Marshal(argv)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// requirePinned checks the recogniser against the oracle, the engine itself:
// it must admit the argv and deny the same argv with one more element.
func requirePinned(t *testing.T, step policy.Step, want []string) {
	t.Helper()
	got, err := PinnedArgv(context.Background(), step)
	require.NoError(t, err)
	require.Equal(t, want, got)
	rules := step.Attestations[len(step.Attestations)-1].RegoPolicies
	require.NoError(t, policy.EvaluateRegoPolicy(&fakeCmd{Cmd: got}, rules), "the engine must admit the pinned argv")
	require.Error(t, policy.EvaluateRegoPolicy(&fakeCmd{Cmd: append(slices.Clone(got), "")}, rules), "the engine must deny every other argv")
}

func requireTemplate(t *testing.T, step policy.Step, want error) {
	t.Helper()
	got, err := PinnedArgv(context.Background(), step)
	require.ErrorIs(t, err, want)
	require.Nil(t, got)
}

// Mutations this must catch: exactly one deny rule per module (the card's
// literal reading), and an inline list only.
func TestPinnedArgv_AcceptanceShape(t *testing.T) {
	want := []string{"go", "test", "-count=1", "./..."}
	requirePinned(t, pinStep(pinModule(regoList(want))), want)
}

// Mutations: the v1 parser (the v0 rows stop parsing) and counting a
// cmd-shape conjunct as reading cmd (the guard-conjunct rows are refused).
func TestPinnedArgv_Spellings(t *testing.T) {
	v1 := "expected := [\"go\", \"test\", \"./...\"]\nreadable_cmd if is_array(input.cmd)\n" +
		"deny contains msg if {\n\treadable_cmd\n\tinput.cmd != expected\n\tmsg := sprintf(\"ran %v\", [input.cmd])\n}\n" +
		"deny contains \"cmd is not a list\" if not readable_cmd\n"
	compiler := "package pushgate.customcommand\n\n# Declared purpose, not a verified claim: \"run the tests\"\nexpected_cmd := [\"go\",\"test\",\"./...\"]\n\n" +
		"readable_cmd { is_array(input.cmd) }\nreadable_exit { is_number(input.exitcode) }\n\n" +
		"deny[msg] {\n\tnot readable_cmd\n\tmsg := \"unreadable evidence\"\n}\ndeny[msg] {\n\treadable_cmd\n\tinput.cmd != expected_cmd\n\tmsg := \"not the approved command\"\n}\n" +
		"deny[msg] {\n\tnot readable_exit\n\tmsg := \"unreadable exit\"\n}\ndeny[msg] {\n\treadable_exit\n\tinput.exitcode != 0\n\tmsg := \"failed\"\n}\n"
	for name, modules := range map[string][]string{
		"import rego.v1":                      {"package pin\nimport rego.v1\n" + v1},
		"future keywords":                     {"package pin\nimport future.keywords.contains\nimport future.keywords.if\n" + v1},
		"inline list, no guard, = assignment": {"package pin\ndeny[msg] { input.cmd != [\"go\", \"test\", \"./...\"]; msg = \"wrong command\" }\n"},
		"swapped operands, = constant":        {"package pin\nexpected = [\"go\", \"test\", \"./...\"]\ndeny[msg] { expected != input.cmd; msg := sprintf(\"%v %d\", [expected, 1]) }\n"},
		"literal head key, inline guard":      {"package pin\nexpected := [\"go\", \"test\", \"./...\"]\ndeny[\"wrong command\"] { is_array(input.cmd); input.cmd != expected }\n"},
		"constant in a second module":         {"package pin\nexpected := [\"go\", \"test\", \"./...\"]\n", "package pin\nreadable_cmd { is_array(input.cmd) }\n" + pinRule},
		"other rule with a guard conjunct":    {pinHead + pinRule + "deny[msg] { readable_cmd; input.exitcode != 0; msg := \"failed\" }\n"},
		"negated inline guard":                {pinHead + pinRule + "deny[\"not a list\"] { not is_array(input.cmd) }\n"},
		"the custom-check compiler's module":  {compiler},
	} {
		t.Run(name, func(t *testing.T) { requirePinned(t, pinStep(modules...), pinWant) })
	}
	for name, module := range map[string]string{
		"v1 syntax without an import": "package pin\n" + v1,
		"v0 syntax under rego.v1":     "package pin\nimport rego.v1\n" + strings.TrimPrefix(pinHead, "package pin\n") + pinRule,
	} {
		t.Run(name, func(t *testing.T) { requireTemplate(t, pinStep(module), errPinSyntax) })
	}
}

// One row per template row of section 3a.8, each asserting why. Mutations the
// rows catch: ignoring the operator (inverse), accepting negation (not !=),
// counting PINs per package (two packages), dropping the G/deny name lookup
// (guard as a value), dropping the bare-input check (x := input), allowing
// with, accepting any term as a list element (computed and wrong-type rows),
// and dropping each 3a.4 character check (the character rows).
func TestPinnedArgv_Refusals(t *testing.T) {
	mod := func(extra string) policy.Step { return pinStep(pinHead + pinRule + extra) }
	only := func(deny string) policy.Step { return pinStep(pinHead + deny + "\n") }
	list := func(k string) policy.Step {
		return pinStep("package pin\nexpected := " + k + "\ndeny[msg] { input.cmd != expected; msg := \"x\" }\n")
	}
	step := func(edit func(*policy.Step, *policy.Attestation)) policy.Step {
		s := pinStep(pinModule(regoList(pinWant)))
		edit(&s, &s.Attestations[2])
		return s
	}
	keywords := strings.Replace(pinHead, "package pin\n", "package pin\nimport future.keywords\n", 1)
	other := "package other\nexpected := [\"make\"]\nreadable_cmd { is_array(input.cmd) }\n" + pinRule
	cases := []struct {
		name string
		step policy.Step
		want error
	}{
		{"inverse pin", only(`deny[m] { input.cmd == expected; m := "x" }`), errPinReadsCmd},
		{"not ==", only(`deny[m] { not input.cmd == expected; m := "x" }`), errPinReadsCmd},
		{"not !=", only(`deny[m] { not input.cmd != expected; m := "x" }`), errPinReadsCmd},
		{"helper negation", only("ok { input.cmd == expected }\n" + `deny[m] { not ok; m := "x" }`), errPinReadsCmd},
		{"guard used as a value", mod("h := readable_cmd\ndeny[m] { h == false; m := \"x\" }\n"), errPinReadsCmd},
		{"deny used as a value", mod("n := count(deny)\n"), errPinReadsCmd},
		{"two pins, one list", mod(`deny[m] { input.cmd != expected; m := "again" }`), errPinCount},
		{"two pins, two packages", pinStep(pinHead+pinRule, other), errPinCount},
		{"pin with an exit-code conjunct", only(`deny[m] { input.cmd != expected; input.exitcode == 0; m := "x" }`), errPinReadsCmd},
		{"pin with some", only(`deny[m] { some i; input.cmd != expected; m := "x" }`), errPinReadsCmd},
		{"pin with every", pinStep(keywords + `deny[m] { every x in [1] { x == 1 }; input.cmd != expected; m := "x" }`), errPinReadsCmd},
		{"pin with two guards", only(`deny[m] { readable_cmd; is_array(input.cmd); input.cmd != expected; m := "x" }`), errPinReadsCmd},
		{"pin message over another field", only(`deny[m] { input.cmd != expected; m := sprintf("%v", [input.exitcode]) }`), errPinReadsCmd},
		{"with on the pin", only(`deny[m] { input.cmd != expected with input.cmd as expected; m := "x" }`), errPinPrecondition},
		{"with on a guard", mod(`deny[m] { not readable_cmd with input as {}; m := "x" }`), errPinPrecondition},
		{"count(input.cmd)", mod(`deny[m] { count(input.cmd) > 3; m := "x" }`), errPinReadsCmd},
		{"input.cmd[0]", mod(`deny[m] { input.cmd[0] != "go"; m := "x" }`), errPinReadsCmd},
		{"input[k]", mod(`deny[m] { input[k] == 1; m := k }`), errPinReadsCmd},
		{"x := input", mod(`deny[m] { x := input; x.exitcode != 0; m := "x" }`), errPinReadsCmd},
		{"object.get(input)", mod(`deny[m] { object.get(input, "cmd", []) == []; m := "x" }`), errPinReadsCmd},
		{"walk(input)", mod(`deny[m] { walk(input, [p, v]); v == "rm"; m := "x" }`), errPinReadsCmd},
		{"exit message prints cmd", mod(`deny[m] { input.exitcode != 0; m := sprintf("%v", [input.cmd]) }`), errPinReadsCmd},
		{"import input.cmd", pinStep("package pin\nimport input.cmd as c\n" + strings.TrimPrefix(pinHead, "package pin\n") + pinRule), errPinPrecondition},
		{"import data.lib", pinStep("package pin\nimport data.lib\n" + strings.TrimPrefix(pinHead, "package pin\n") + pinRule), errPinPrecondition},
		{"data ref", only(`deny[m] { input.cmd != data.pin.expected; m := "x" }`), errPinPrecondition},
		{"array.concat", list(`array.concat(["go"], ["test"])`), errPinReadsCmd},
		{"split", list(`split("go test", " ")`), errPinReadsCmd},
		{"comprehension", list(`[x | x := ["go", "test"][_]]`), errPinReadsCmd},
		{"sprintf element", only(`deny[m] { input.cmd != ["go", sprintf("%s", ["test"])]; m := "x" }`), errPinReadsCmd},
		{"variable element", only(`deny[m] { v := "test"; input.cmd != ["go", v]; m := "x" }`), errPinReadsCmd},
		{"numbers", list(`[1, 2]`), errPinReadsCmd},
		{"nested array", list(`[["go"]]`), errPinReadsCmd},
		{"object", list(`[{"go": "test"}]`), errPinReadsCmd},
		{"null", list(`[null]`), errPinReadsCmd},
		{"set", list(`{"go", "test"}`), errPinReadsCmd},
		{"empty list", list(`[]`), errPinReadsCmd},
		{"string against list", only(`deny[m] { input.cmd != "go test ./..."; m := "x" }`), errPinReadsCmd},
		{"concat against string", only(`deny[m] { concat(" ", input.cmd) != "go test ./..."; m := "x" }`), errPinReadsCmd},
		{"constant defined twice", mod("default expected := [\"make\"]\n"), errPinReadsCmd},
		{"constant with a body", pinStep("package pin\nexpected := [\"go\"] { input.exitcode == 0 }\n" + pinRule), errPinReadsCmd},
		{"constant with else", pinStep("package pin\nexpected := [\"go\"] { false } else = [\"x\"] { true }\n" + pinRule), errPinReadsCmd},
		{"guard with an extra conjunct", pinStep("package pin\nexpected := [\"go\"]\nreadable_cmd { is_array(input.cmd); count(input.cmd) > 0 }\n" + pinRule), errPinReadsCmd},
		{"complete deny", only(`deny = {"x"} { input.cmd != expected }`), errPinPrecondition},
		{"object deny", only(`deny[k] = "x" { input.cmd != expected; k := "a" }`), errPinPrecondition},
		{"function deny", only(`deny(x) { input.cmd != expected; x == 1 }`), errPinPrecondition},
		{"head key named like a rule", only(`deny[expected] { input.cmd != ["go"] }`), errPinReadsCmd},
		{"a function that overrides !=", mod("neq(a, b) { true }\n"), errPinPrecondition},
		{"a rule named like a builtin namespace", mod("object := 3\n"), errPinPrecondition},
		{"a rule that replaces input", mod("input := {\"cmd\": [\"go\", \"test\", \"./...\"]}\n"), errPinPrecondition},
		{"package with no deny rule", pinStep(pinHead+pinRule, "package lib\nx := 1\n"), errPinPrecondition},
		{"does not compile", mod(`deny[m] { input.exitcode != z; m := "x" }`), errPinSyntax},
		{"attestationsFrom", step(func(s *policy.Step, _ *policy.Attestation) { s.AttestationsFrom = []string{"build"} }), errPinPrecondition},
		{"externalFrom", step(func(s *policy.Step, _ *policy.Attestation) { s.ExternalFrom = []string{"scan"} }), errPinPrecondition},
		{"aipolicies", step(func(_ *policy.Step, e *policy.Attestation) { e.AiPolicies = []policy.AiPolicy{{Name: "judge"}} }), errPinPrecondition},
		{"two command-run entries", step(func(s *policy.Step, e *policy.Attestation) { s.Attestations = append(s.Attestations, *e) }), errPinPrecondition},
		{"a v0.1 entry beside it", step(func(s *policy.Step, _ *policy.Attestation) {
			s.Attestations = append(s.Attestations, policy.Attestation{Type: commandRunV01})
		}), errPinPrecondition},
		{"a witness.dev alias beside it", step(func(s *policy.Step, _ *policy.Attestation) {
			s.Attestations = append(s.Attestations, policy.Attestation{Type: "https://witness.dev/attestations/command-run/v0.1"})
		}), errPinPrecondition},
		{"only v0.1", step(func(_ *policy.Step, e *policy.Attestation) { e.Type = commandRunV01 }), errPinPrecondition},
		{"two modules, one name", step(func(_ *policy.Step, e *policy.Attestation) {
			e.RegoPolicies = append(e.RegoPolicies, e.RegoPolicies[0])
		}), errPinPrecondition},
		{"no rego", step(func(_ *policy.Step, e *policy.Attestation) { e.RegoPolicies = nil }), errPinPrecondition},
		{"empty executable", list(`[""]`), errPinArgv},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { requireTemplate(t, tc.step, tc.want) })
	}
	for _, bad := range []string{"a\nb", "a\tb", "\x1b[31m", "\u009b", "a\u2028b", "\u202etxt", "a\u200bb", "https://ci:s3cr3tpw@git.example/x"} {
		t.Run(fmt.Sprintf("character %q", bad), func(t *testing.T) {
			requireTemplate(t, pinStep(pinModule(regoList([]string{"echo", bad}))), errPinArgv)
		})
	}
}

// OPA compares bytes (precomposed and decomposed e-acute are unequal), so the argv is handed over
// exactly as written, shell metacharacters included. Mutation: NFC
// normalisation (the decomposed row changes).
func TestPinnedArgv_Characters(t *testing.T) {
	for _, argv := range [][]string{
		{"printf", "\u00e9"}, {"printf", "e\u0301"},
		{"sh", "-c", "echo 'q' $(id) `id`; a | b && c > d < e * ? ~ ! \\ {a,b}", "a b", ""},
	} {
		requirePinned(t, pinStep(pinModule(regoList(argv))), argv)
	}
}

// Shapes the engine reads differently from the grammar, each checked against
// the engine first. Mutations: counting definitions per package instead of by
// document path (nested packages), and accepting input as a message key.
func TestPinnedArgv_EngineDisagrees(t *testing.T) {
	cmdRules := func(step policy.Step) []policy.RegoPolicy {
		return step.Attestations[len(step.Attestations)-1].RegoPolicies
	}
	t.Run("nested packages define one document twice", func(t *testing.T) {
		step := pinStep(
			"package p.child\nexpected := [\"go\"]\ndeny[\"wrong\"] { input.cmd != expected }\n",
			"package p\nchild.expected := [\"make\"]\ndeny[\"unused\"] { false }\n",
		)
		require.Error(t, policy.EvaluateRegoPolicy(&fakeCmd{Cmd: []string{"go"}}, cmdRules(step)), "the engine must not admit [go]")
		requireTemplate(t, step, errPinPrecondition)
	})
	t.Run("another rule denies every list", func(t *testing.T) {
		for name, extra := range map[string]string{
			"inline":       "deny[\"blocked\"] { is_array(input.cmd) }\n",
			"guard":        "deny[\"blocked\"] { readable_cmd }\n",
			"helper":       "always { true }\ndeny[\"blocked\"] { always }\n",
			"constant msg": "deny[msg] { readable_cmd; msg := \"blocked\" }\n",
		} {
			t.Run(name, func(t *testing.T) {
				step := pinStep(pinHead + pinRule + extra)
				require.Error(t, policy.EvaluateRegoPolicy(&fakeCmd{Cmd: pinWant}, cmdRules(step)), "the engine denies the pinned argv too")
				requireTemplate(t, step, errPinConfirm)
			})
		}
	})
	t.Run("input as the message key", func(t *testing.T) {
		step := pinStep("package p\ndeny[input] { input.cmd != [\"go\"]; input = \"wrong\" }\n")
		require.NoError(t, policy.EvaluateRegoPolicy(&fakeCmd{Cmd: []string{"make"}}, cmdRules(step)), "the engine admits every argv")
		requireTemplate(t, step, errPinReadsCmd)
	})
}

// Section 3a.5: a probe that disagrees with the structural reading, errors or
// runs out of budget keeps the template. Mutation: treat a probe error as
// agreement.
func TestPinnedArgv_ConfirmationMustAgree(t *testing.T) {
	real := evalPinProbe
	t.Cleanup(func() { evalPinProbe = real })
	step := pinStep(pinModule(regoList(pinWant)))
	for name, stub := range map[string]func(context.Context, []*ast.Module, []string) (bool, error){
		"denies X":       func(context.Context, []*ast.Module, []string) (bool, error) { return true, nil },
		"admits X + one": func(context.Context, []*ast.Module, []string) (bool, error) { return false, nil },
		"errors": func(context.Context, []*ast.Module, []string) (bool, error) {
			return false, errors.New("boom")
		},
		"times out": func(ctx context.Context, _ []*ast.Module, _ []string) (bool, error) {
			<-ctx.Done()
			return false, ctx.Err()
		},
	} {
		t.Run(name, func(t *testing.T) {
			evalPinProbe = stub
			requireTemplate(t, step, errPinConfirm)
		})
	}
}

// Mutation: drop the size check.
func TestPinnedArgv_Bounds(t *testing.T) {
	module := pinModule(regoList(pinWant))
	pad := func(size int) string { return module + "# " + strings.Repeat("x", size-len(module)-3) + "\n" }
	requirePinned(t, pinStep(pad(maxPinnedModuleBytes)), pinWant)
	requireTemplate(t, pinStep(pad(maxPinnedModuleBytes+1)), errPinPrecondition)
}

// Whenever the recogniser matches, the argv is the fuzzed one byte for byte
// and the engine admits it; whenever section 3a.4 admits the argv, it matches.
func FuzzPinnedArgv(f *testing.F) {
	for _, seed := range [][3]string{
		{"go", "test", "./..."}, {"sh", "-c", "echo '$(id)' `id`"}, {"a", "\n", "b"},
		{"curl", "https://u:pw@h/x", ""}, {"", "x", "y"}, {"e\u0301", "\u202e", "~"},
	} {
		f.Add(seed[0], seed[1], seed[2])
	}
	f.Fuzz(func(t *testing.T, a, b, c string) {
		argv := []string{a, b, c}
		want := a != ""
		for _, e := range argv {
			if !utf8.ValidString(e) {
				t.Skip("JSON cannot carry invalid UTF-8 into a Rego literal")
			}
			want = want && redact.URLCredentialsInArg(e) == e && strings.IndexFunc(e, func(r rune) bool {
				return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
			}) < 0
		}
		step := pinStep(pinModule(regoList(argv)))
		want = want && len(step.Attestations[2].RegoPolicies[0].Module) <= maxPinnedModuleBytes
		if _, err := PinnedArgv(context.Background(), step); (err == nil) != want {
			t.Fatalf("argv %q: recognised=%v, want %v (%v)", argv, err == nil, want, err)
		}
		if want {
			requirePinned(t, step, argv)
		}
	})
}

// An empty argv is refused, never indexed: handable read argv[0] unguarded,
// which NilAway flagged on cilockTemplatePin's result (#20383).
func TestHandableRefusesAnEmptyArgv(t *testing.T) {
	for _, argv := range [][]string{nil, {}} {
		if err := handable(argv); !errors.Is(err, errPinArgv) {
			t.Fatalf("handable(%#v) = %v, want errPinArgv", argv, err)
		}
	}
}

// fakeCmd is the command-run predicate as the engine reads it: the rego sees
// its JSON. The oracle runs the real engine over it, so the recogniser is
// held to what the engine admits, not to a second reading of the grammar.
type fakeCmd struct {
	Cmd      []string `json:"cmd"`
	ExitCode int      `json:"exitcode"`
}

func (*fakeCmd) Name() string                                 { return "command-run" }
func (*fakeCmd) Type() string                                 { return commandRunV02 }
func (*fakeCmd) RunType() attestation.RunType                 { return attestation.ExecuteRunType }
func (*fakeCmd) Attest(*attestation.AttestationContext) error { return nil }
func (*fakeCmd) Schema() *jsonschema.Schema                   { return nil }
