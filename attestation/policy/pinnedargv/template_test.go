// jade:ring local

package pinnedargv

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/policy/seededrules"
	"github.com/stretchr/testify/require"
)

// #15964: the live dagger-check v1 release (2026-10-28) pinned its argv with
// `cilock policy template`'s command-pin rule, beside its command-succeeded
// rule, and the refusal still printed `-- <the command this step attests>`.

var daggerArgv = []string{"dagger", "check", "--progress", "report"}

func cilockPinModule(list string) string {
	return strings.Replace(cilockCommandPinModule, cilockArgvHole, list, 1)
}

func cilockStep(modules ...string) policy.Step {
	rego := make([]policy.RegoPolicy, 0, len(modules))
	for i, m := range modules {
		rego = append(rego, policy.RegoPolicy{Name: "rule-" + strconv.Itoa(i), Module: []byte(m)})
	}
	return policy.Step{Name: "dagger-check", Attestations: []policy.Attestation{
		{Type: "https://aflock.ai/attestations/git/v0.1"},
		{Type: commandRunV02, RegoPolicies: rego},
	}}
}

func TestPinnedArgv_CilockCommandPinTemplate(t *testing.T) {
	list := regoList(daggerArgv)
	for name, modules := range map[string][]string{
		"pin alone":                {cilockPinModule(list)},
		"succeeded, then pin":      {cilockCommandSucceededModule, cilockPinModule(list)},
		"pin, then succeeded":      {cilockPinModule(list), cilockCommandSucceededModule},
		"html-escaped json string": {cilockPinModule(`["sh","-c","a > b"]`)},
	} {
		t.Run(name, func(t *testing.T) {
			want := daggerArgv
			if strings.Contains(name, "html") {
				want = []string{"sh", "-c", "a > b"}
			}
			requirePinned(t, cilockStep(modules...), want)
		})
	}
}

// Anything but the exact templates is the section 3a grammar's to judge, and
// these the grammar refuses: the template is only recognised whole.
func TestPinnedArgv_CilockTemplateRefusals(t *testing.T) {
	list := regoList(daggerArgv)
	pin := cilockPinModule(list)
	for name, modules := range map[string][]string{
		"two pins":               {pin, cilockPinModule(`["make"]`)},
		"the same package twice": {cilockCommandSucceededModule, cilockCommandSucceededModule, pin},
		"no pin":                 {cilockCommandSucceededModule},
		"an extra rule on cmd":   {pin, "package extra\n\ndeny[msg] { count(input.cmd) > 9; msg := \"long\" }\n"},
		"edited pin text":        {strings.Replace(pin, "pred.cmd != expected", "pred.cmd == expected", 1)},
		"rule after the list":    {cilockPinModule(list + "\nexpected2 := 1")},
		"empty list":             {cilockPinModule(`[]`)},
		"not strings":            {cilockPinModule(`[1, 2]`)},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := PinnedArgv(context.Background(), cilockStep(modules...))
			require.Error(t, err)
			require.Nil(t, got)
		})
	}
}

// A null element reads as "" through encoding/json, but the engine compares
// against null: the confirmation must catch the disagreement.
func TestPinnedArgv_CilockTemplateConfirmationCatchesNull(t *testing.T) {
	got, err := PinnedArgv(context.Background(), cilockStep(cilockPinModule(`["dagger", null]`)))
	require.ErrorIs(t, err, errPinConfirm)
	require.Nil(t, got)
}

// TestCilockTemplatesMatchRookery holds the copies above equal to the
// modules cilock writes, so a template change in rookery cannot silently
// turn every pinned release back into a placeholder.
func TestCilockTemplatesMatchRookery(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "../../../cilock/cli/policy_rules.go", nil, 0)
	require.NoError(t, err)
	consts := map[string]ast.Expr{}
	for _, decl := range f.Decls {
		g, ok := decl.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, spec := range g.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if i < len(vs.Values) {
					consts[n.Name] = vs.Values[i]
				}
			}
		}
	}
	var eval func(ast.Expr) string
	eval = func(e ast.Expr) string {
		switch x := e.(type) {
		case *ast.BasicLit:
			s, err := strconv.Unquote(x.Value)
			require.NoError(t, err)
			return s
		case *ast.BinaryExpr:
			require.Equal(t, token.ADD, x.Op)
			return eval(x.X) + eval(x.Y)
		case *ast.Ident:
			v, ok := consts[x.Name]
			require.True(t, ok, "const %s", x.Name)
			return eval(v)
		case *ast.SelectorExpr:
			// cilock aliases the modules it shares with discovery to the
			// seededrules package; follow the alias to the real text, and
			// refuse any other qualified name.
			pkg, ok := x.X.(*ast.Ident)
			require.True(t, ok && pkg.Name == "seededrules", "unexpected qualifier %v", x.X)
			shared := map[string]string{
				"PredRead":         seededrules.PredRead,
				"CommandSucceeded": seededrules.CommandSucceeded,
				"CommandPinModule": seededrules.CommandPinModule,
			}
			v, ok := shared[x.Sel.Name]
			require.True(t, ok, "seededrules.%s is not a module this test holds equal", x.Sel.Name)
			return v
		}
		t.Fatalf("unexpected expression %T", e)
		return ""
	}
	for rookery, ours := range map[string]string{
		"predRead":               cilockPredRead,
		"commandPinModule":       strings.Replace(cilockCommandPinModule, cilockArgvHole, "__ARGV__", 1),
		"commandSucceededModule": cilockCommandSucceededModule,
	} {
		v, ok := consts[rookery]
		require.True(t, ok, "rookery no longer defines %s", rookery)
		require.Equal(t, eval(v), ours, "%s drifted from rookery", rookery)
	}
}
