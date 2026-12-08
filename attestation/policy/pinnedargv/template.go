package pinnedargv

import (
	"encoding/json"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/open-policy-agent/opa/ast"
)

// The command-run modules `cilock policy template` writes (rookery
// cilock/cli/policy_rules.go: predRead, commandPinModule,
// commandSucceededModule), byte for byte. They read the predicate through
// `pred := object.get(input, "attestation", input)` and a total `field`
// accessor, which the grammar of section 3a refuses as reading the bare input.
// Their meaning is fixed, so an entry built only from them is read by exact
// text instead (#15964): the live dagger-check v1 release pinned
// ["dagger","check","--progress","report"] with this rule and still got the
// placeholder. TestCilockTemplatesMatchRookery holds these equal to rookery.
const cilockPredRead = `pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d
`

const cilockArgvHole = "__ARGV__"

const cilockCommandPinModule = `package commandrun_pinned

` + cilockPredRead + `
expected := ` + cilockArgvHole + `

readable_cmd { is_array(field(pred, "cmd", null)) }

deny[msg] {
	not readable_cmd
	msg := "unreadable evidence: command-run has no cmd argv"
}

deny[msg] {
	readable_cmd
	pred.cmd != expected
	msg := sprintf("command must be %v; got %v", [expected, pred.cmd])
}
`

const cilockCommandSucceededModule = `package commandrun_succeeded

` + cilockPredRead + `
readable_exit { is_number(field(pred, "exitcode", null)) }

deny[msg] {
	not readable_exit
	msg := "unreadable evidence: command-run has no numeric exitcode"
}

deny[msg] {
	readable_exit
	pred.exitcode != 0
	msg := sprintf("wrapped command exited %v, not 0", [pred.exitcode])
}
`

// cilockTemplatePin reads the argv an entry built only from cilock's
// templates pins: exactly one command-pin module, any other module exactly
// the command-succeeded module, and no package twice. modules are the
// entry's modules as commandRunModules parsed them, in the same order. The
// pin module is returned as the probe; confirmPin still has the engine
// admit the argv and deny the argv plus one element. Any other shape is not
// a match, and the caller applies the section 3a grammar.
func cilockTemplatePin(step policy.Step, modules []*ast.Module) ([]string, []*ast.Module, bool) {
	var rego []policy.RegoPolicy
	for _, a := range step.Attestations {
		if strings.Contains(a.Type+" "+attestation.LegacyAlternate(a.Type), "/command-run/") {
			rego = a.RegoPolicies
		}
	}
	if len(rego) == 0 || len(rego) != len(modules) {
		return nil, nil, false
	}
	head, tail, _ := strings.Cut(cilockCommandPinModule, cilockArgvHole)
	var argv []string
	var probe []*ast.Module
	packages := map[string]bool{}
	for i, p := range rego {
		key := modules[i].Package.Path.String()
		if packages[key] {
			return nil, nil, false
		}
		packages[key] = true
		src := string(p.Module)
		switch {
		case src == cilockCommandSucceededModule:
		case probe == nil && strings.HasPrefix(src, head) && strings.HasSuffix(src, tail) && len(src) >= len(head)+len(tail):
			if err := json.Unmarshal([]byte(src[len(head):len(src)-len(tail)]), &argv); err != nil || len(argv) == 0 {
				return nil, nil, false
			}
			probe = []*ast.Module{modules[i]}
		default:
			return nil, nil, false
		}
	}
	if probe == nil {
		return nil, nil, false
	}
	return argv, probe, true
}
