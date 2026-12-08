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

// Package seededrules holds the Rego modules that more than one author of a
// policy writes, so `cilock policy template` and the platform's policy
// discovery emit the same bytes for the same rule. Each module follows the
// disciplines in cilock/cli/policy_rules.go: it reads the predicate through
// PredRead (wrapped or bare), fails closed on a missing or mistyped field, and
// builds every message from total accessors.
package seededrules

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Rule ids, the regopolicies names the modules are written under.
const (
	RuleCommandSucceeded = "command-succeeded"
	RuleCommandPin       = "command-pin"
)

// PredRead is the shape-agnostic read every module opens with, plus field,
// the total accessor every module reads nested evidence through: a field of
// something that is not an object is the default, never an error or
// undefined, so a message built from it cannot drop the deny it belongs to.
const PredRead = `pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d
`

// CommandSucceeded denies a command-run whose exit code is not 0.
const CommandSucceeded = `package commandrun_succeeded

` + PredRead + `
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

// argvSlot is where CommandPin writes the argv.
const argvSlot = "__ARGV__"

// CommandPinModule denies a command-run whose argv is not the pinned one. Use
// CommandPin to fill the slot.
const CommandPinModule = `package commandrun_pinned

` + PredRead + `
expected := ` + argvSlot + `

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

// CommandPin is CommandPinModule with argv as the pinned command. A command
// needs an executable, so an empty argv or a blank first word is refused; every
// later word is data, including an empty one (`printf '%s' ”`), and is pinned
// exactly because the module compares the whole list.
func CommandPin(argv []string) (string, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return "", errors.New("the argv names no executable")
	}
	lit, err := json.Marshal(argv)
	if err != nil {
		return "", fmt.Errorf("argv: %w", err)
	}
	return strings.Replace(CommandPinModule, argvSlot, string(lit), 1), nil
}
