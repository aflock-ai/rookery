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
	"errors"
	"fmt"
	"slices"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/redact"
	"github.com/aflock-ai/rookery/attestation/registry"
)

// keepArgOption is the option name; the CLI flag is
// --attestor-command-run-keep-arg (registry.AttestorFlagName).
const keepArgOption = "keep-arg"

// argvKeptCmdlinesRedacted is _meta.argvKept.cmdlines in v1: the traced
// cmdlines[] table did not get the exemption, and the record says so.
const argvKeptCmdlinesRedacted = "redacted"

// V02ArgvKept is _meta.argvKept: which argv elements the operator exempted
// from the URL-userinfo scrub. A verifier needs it to tell an allowlisted
// goal from a leaked credential when both have the user:password@host shape
// (docs/design/commandrun-keep-arg.md, "The crux").
type V02ArgvKept struct {
	// Declared is every string the operator declared, sorted and
	// deduplicated, whether or not it matched an element, with sensitive
	// environment values masked (recordedDeclarations).
	Declared []string `json:"declared"`
	// CmdIndexes are the cmd indexes (0-based, as a policy reads input.cmd[i])
	// where a declared string matched AND the scrub would have changed the
	// element. Empty, never null, when nothing was kept.
	CmdIndexes []int `json:"cmdIndexes"`
	// Cmdlines is "redacted": cmdlines[] keeps today's redaction.
	Cmdlines string `json:"cmdlines"`
}

func keepArgConfigOption() registry.Configurer {
	return registry.StringArrayConfigOption(
		keepArgOption,
		"An exact argv element the URL-userinfo scrub leaves as it is in the signed cmd, for a "+
			"build argument that has the user:password@host shape but is not a credential, such as "+
			"the Maven goal codex:getLatestBuild@secretStoreBuild. Repeatable; each value is one whole "+
			"element, matched byte for byte. Sensitive environment values are still masked, and the "+
			"declared strings are recorded in the signed _meta.argvKept. Do not declare a credential.",
		nil,
		func(a attestation.Attestor, declared []string) (attestation.Attestor, error) {
			rc, ok := a.(*CommandRun)
			if !ok {
				return a, fmt.Errorf("unexpected attestor type: %T is not a command-run attestor", a)
			}
			return rc, rc.setKeepArgs(declared)
		},
	)
}

var errEmptyKeepArg = errors.New("keep-arg: an empty value matches no argv element the scrub changes; remove it")

// setKeepArgs records the operator's declarations, sorted and deduplicated.
// An empty string is refused ("Match rules" 4).
func (rc *CommandRun) setKeepArgs(declared []string) error {
	if slices.Contains(declared, "") {
		return errEmptyKeepArg
	}
	if len(declared) == 0 {
		rc.keepArgs = nil
		return nil
	}
	keep := slices.Clone(declared)
	slices.Sort(keep)
	rc.keepArgs = slices.Compact(keep)
	return nil
}

// redactArgvKeeping is redactArgv with the keep-arg exemption. Each element is
// masked for sensitive environment values first; an element whose MASKED
// bytes equal a declared string skips only the URL-userinfo scrub. So a
// declaration can never re-expose an environment secret ("Match rules" 3), and
// an element that is not exactly a declared string, a superstring or
// near-miss included, is redacted as today ("Match rules" 1 and 2).
//
// A kept element still loses the value of every credential-named query
// parameter (redact.URLQueryCredentials), read whole as the element is: the
// exemption is from the userinfo scrub only, so a declaration cannot sign a
// presigned URL's signature either.
//
// It returns the _meta.argvKept record, or nil when nothing was declared.
func redactArgvKeeping(argv, keepArgs []string) *V02ArgvKept {
	var rec *V02ArgvKept
	if len(keepArgs) > 0 {
		rec = &V02ArgvKept{Declared: recordedDeclarations(keepArgs), CmdIndexes: []int{}, Cmdlines: argvKeptCmdlinesRedacted}
	}
	for i := range argv {
		masked := redactSensitiveEnvValues(argv[i])
		scrubbed := redact.URLCredentialsInArg(masked)
		if rec != nil && scrubbed != masked && slices.Contains(keepArgs, masked) {
			argv[i] = redact.URLQueryCredentials(masked)
			rec.CmdIndexes = append(rec.CmdIndexes, i)
			continue
		}
		argv[i] = redact.URLQueryCredentials(scrubbed)
	}
	return rec
}

// recordedDeclarations is _meta.argvKept.declared: each declaration with the
// values of sensitive environment variables and of credential-named query
// parameters masked, as every other string the predicate signs is. A declaration that carries an environment secret matches
// nothing (rule 3), and its record must not publish that secret either,
// whether or not any argv element matched. Sorted and deduplicated after the
// mask, which can make two declarations equal.
func recordedDeclarations(keepArgs []string) []string {
	out := make([]string, len(keepArgs))
	for i, s := range keepArgs {
		out[i] = redact.URLQueryCredentials(redactSensitiveEnvValues(s))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// redactRecordedCommand scrubs the two argv sinks of the signed predicate once
// the command has run: cmd, with the keep-arg exemption, and every traced
// cmdline, without it (v1 keeps cmdlines[] redacted; "Where it applies").
func (r *CommandRun) redactRecordedCommand() {
	r.argvKept = redactArgvKeeping(r.Cmd, r.keepArgs)
	redactProcessCmdlines(r.Processes)
}
