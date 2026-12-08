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
			"the Maven goal codex:getLatestBuild@secret.store, whose dotted execution id reads as a proxy host. "+
			"Repeatable; each value is one whole "+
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
// A positional argument of a Maven invocation is scrubbed by
// redact.URLCredentialsInMavenArg, which keeps a goal of tight shape
// (mavenPositionals), and the value of a flag that names a secret is masked
// whole (secretFlagValues). The secret-keyed mask (redactSecretKeyedValue)
// runs last, on the URL scrub's output, kept elements included: it rewrites
// bytes after an '=', and run first it could split a userinfo whose password
// holds one and hide its at-sign from the URL scrub.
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
	maven, secret := mavenPositionals(argv), secretFlagValues(argv)
	for i := range argv {
		masked := redactSensitiveEnvValues(argv[i])
		if secret[i] {
			masked = redact.Marker
		}
		scrub := redact.URLCredentialsInArg
		if maven[i] {
			scrub = redact.URLCredentialsInMavenArg
		}
		scrubbed := scrub(masked)
		if rec != nil && scrubbed != masked && slices.Contains(keepArgs, masked) {
			argv[i] = redactSecretKeyedValue(redact.URLQueryCredentials(masked))
			rec.CmdIndexes = append(rec.CmdIndexes, i)
			continue
		}
		argv[i] = redactSecretKeyedValue(redact.URLQueryCredentials(scrubbed))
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
		out[i] = redactSecretKeyedValue(redact.URLQueryCredentials(redactSensitiveEnvValues(s)))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// redactRecordedCommand scrubs the two argv sinks of the signed predicate once
// the command has run: cmd, with the keep-arg exemption, and every traced
// cmdline, without it (v1 keeps cmdlines[] redacted; "Where it applies").
func (r *CommandRun) redactRecordedCommand() {
	// The env-value pass first, on each cmd element and each cmdline.
	// Cmdline was already through procCmdline at trace time, a free function
	// with no run to ask; that only removes bytes, so a spelling it left is
	// still whole here.
	for i := range r.Cmd {
		r.Cmd[i] = r.secrets.scrub(r.Cmd[i])
	}
	for i := range r.Processes {
		r.Processes[i].Cmdline = r.secrets.scrub(r.Processes[i].Cmdline)
		for j := range r.Processes[i].Argv {
			r.Processes[i].Argv[j] = r.secrets.scrub(r.Processes[i].Argv[j])
		}
	}
	r.argvKept = redactArgvKeeping(r.Cmd, r.keepArgs)
	redactProcessCmdlines(r.Processes)
}
