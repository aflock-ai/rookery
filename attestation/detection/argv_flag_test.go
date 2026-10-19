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

package detection

import (
	"strings"
	"testing"
)

// argv_flag matches a whole argument, or flag=value, after argv[0] and
// before a bare "--"; the flag's spelling anywhere else (inside a file name,
// another flag's value, the program name, a positional after "--") is not
// the flag.
func TestArgvFlagMatchesWholeArgumentsOnly(t *testing.T) {
	flags := []string{"--json", "--json-output"}
	for _, tc := range []struct {
		argv []string
		want bool
	}{
		{[]string{"semgrep", "--json"}, true},
		{[]string{"semgrep", "--config", "p/python", "--json", "--output", "r.json", "."}, true},
		{[]string{"semgrep", "--json-output", "r.json", "."}, true},
		{[]string{"semgrep", "--json-output=r.json", "."}, true},
		{[]string{"semgrep", "--sarif", "--output", "semgrep--json.sarif", "."}, false},
		{[]string{"semgrep", "--sarif-output=out--json.sarif", "."}, false},
		{[]string{"semgrep", "--sarif", "--output", "--jsonish", "."}, false},
		{[]string{"semgrep", "--sarif", "--json-outputs", "."}, false},
		{[]string{"semgrep", "--sarif", "--", "--json"}, false},
		{[]string{"--json"}, false},
		{[]string{"semgrep", "--sarif", "a --json b"}, false},
		{nil, false},
	} {
		got := Evaluate(&Predicate{ArgvFlag: flags}, &EvalContext{Gate: GatePre, Argv: tc.argv}).State == StateMatch
		if got != tc.want {
			t.Errorf("argv %q: matched=%v, want %v", tc.argv, got, tc.want)
		}
	}
}

func TestArgvFlagValidation(t *testing.T) {
	for flag, ok := range map[string]bool{"--json": true, "-j": true, "json": false, "--json=x": false, "--a b": false, "": false} {
		err := validatePredicate(&Predicate{ArgvFlag: []string{flag}}, GatePre, "pre.warn_unless")
		if (err == nil) != ok {
			t.Errorf("argv_flag %q: err=%v, want ok=%v", flag, err, ok)
		}
		if err != nil && !strings.Contains(err.Error(), "argv_flag") {
			t.Errorf("argv_flag %q: error does not name the predicate: %v", flag, err)
		}
	}
}

// An option that takes a value consumes the next argument, so that argument is
// never a flag even when it is spelled like one: in "--output --json" the
// "--json" is the output file name. Only "--opt value" consumes; "--opt=value"
// and an attached short "-ovalue" carry their value in the same argument.
func TestArgvFlagSkipsTheValueOfAValueOption(t *testing.T) {
	p := &Predicate{ArgvFlag: []string{"--json", "--json-output"}, ArgvFlagValueOptions: []string{"--output", "-o", "--config"}}
	for _, tc := range []struct {
		argv []string
		want bool
	}{
		{[]string{"semgrep", "--sarif", "--output", "--json", "."}, false},
		{[]string{"semgrep", "--sarif", "-o", "--json", "."}, false},
		{[]string{"semgrep", "--config", "--json", "--sarif", "."}, false},
		{[]string{"semgrep", "--sarif", "--output", "--json-output", "."}, false},
		{[]string{"semgrep", "--sarif", "--output"}, false},
		{[]string{"semgrep", "--output", "r.json", "--json", "."}, true},
		{[]string{"semgrep", "--output=r.sarif", "--json", "."}, true},
		{[]string{"semgrep", "-or.sarif", "--json", "."}, true},
		{[]string{"semgrep", "--config", "p/python", "--json-output", "r.json"}, true},
	} {
		got := Evaluate(p, &EvalContext{Gate: GatePre, Argv: tc.argv}).State == StateMatch
		if got != tc.want {
			t.Errorf("argv %q: matched=%v, want %v", tc.argv, got, tc.want)
		}
	}
}

// argv_flag_value_options belongs to argv_flag: it is validated like a flag
// list and refused on a node that is not an argv_flag, where nothing reads it.
func TestArgvFlagValueOptionsValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		p  Predicate
		ok bool
	}{
		"with argv_flag":    {Predicate{ArgvFlag: []string{"--json"}, ArgvFlagValueOptions: []string{"--output", "-o"}}, true},
		"not a flag":        {Predicate{ArgvFlag: []string{"--json"}, ArgvFlagValueOptions: []string{"output"}}, false},
		"carries a value":   {Predicate{ArgvFlag: []string{"--json"}, ArgvFlagValueOptions: []string{"--output=x"}}, false},
		"without argv_flag": {Predicate{ArgvContains: "--json", ArgvFlagValueOptions: []string{"--output"}}, false},
	} {
		err := validatePredicate(&tc.p, GatePre, "pre.warn_unless")
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", name, err, tc.ok)
		}
		if err != nil && !strings.Contains(err.Error(), "argv_flag_value_options") {
			t.Errorf("%s: error does not name the field: %v", name, err)
		}
	}
}
