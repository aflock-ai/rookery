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
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/attestation/redact"
)

// procCmdline turns the bytes of /proc/<pid>/cmdline, argv joined by NULs,
// into the Cmdline a traced process is signed with: the elements joined by
// one space, with the ends trimmed.
//
// Each element loses the userinfo of a URL in it BEFORE the join, read whole
// as redactArgv reads the top-level cmd (redact.URLCredentialsInArg). The
// join is where the argv boundaries go: a password holding a space
// ("http://u:my pw@proxy:3128", a credential to Node's WHATWG parser) is one
// element here and two words in the joined line, where the end-of-run text
// scrub (redactProcessCmdlines) finds no URL in either. The traced
// top-level process has the same argv as cmd, so without this the password
// redactArgv takes out of cmd would be signed again in Cmdlines[].
//
// Each element also loses the value of every credential-named query
// parameter, read whole (redact.URLQueryCredentials): the joined line's text
// pass ends such a value at the line, and here it ends at the element.
//
// An element whose redaction names no host ends in "******@". When another
// element follows, a '/' is written after it, as the text scrub writes one,
// so the next element is not read as the host.
//
// The values of sensitive environment variables are masked first, over the
// whole cmdline (redactSensitiveEnvValuesInCmdline), as redactArgv and
// redactOutput mask them before the URL scrub. That scrub finds a value byte
// for byte, and the URL scrub rewrites the bytes: once the userinfo of
// API_TOKEN="https://u:pw@host/?token=..." is gone, the end-of-run pass no
// longer finds the value, and the query token, which is not userinfo, would
// be signed.
func procCmdline(raw string) string {
	elems, _ := procElements(raw)
	return strings.TrimSpace(strings.Join(elems, " "))
}

// procElements is procCmdline before the join: raw split at its NULs, each
// element redacted as procCmdline describes. A NUL-terminated raw ends in
// one empty element. bounded is false when the environment-value mask ran
// across a NUL and joined elements: the list then no longer says where the
// process's arguments ended.
func procElements(raw string) (args []string, bounded bool) {
	masked := redactSensitiveEnvValuesInCmdline(raw)
	bounded = strings.Count(masked, "\x00") == strings.Count(raw, "\x00")
	args = strings.Split(masked, "\x00")
	last := len(args) - 1
	for last >= 0 && strings.TrimSpace(args[last]) == "" {
		last--
	}
	secret := secretFlagValues(args)
	for i, arg := range args {
		if secret[i] {
			arg = redact.Marker
		}
		// URL scrub first, then the secret-keyed mask (see redactArgvKeeping).
		redacted := redact.URLQueryCredentials(redact.URLCredentialsInArg(arg))
		if redacted != arg && i < last && strings.HasSuffix(redacted, redact.Marker+"@") {
			redacted += "/"
		}
		args[i] = redactSecretKeyedValue(redacted)
	}
	return args, bounded
}

// setCmdline records a process's command line from raw, the bytes of
// /proc/<pid>/cmdline (each element NUL-terminated), and its argv as a list
// (docs/design/planned/trace-argv-list.md). The list is written only when
// raw is whole and is the argv the exec received: listable is false for a
// copy the kernel truncated and for a /proc read that is not synchronised
// with the exec (the process may have rewritten its argv area by then), and
// raw that does not end in NUL gives none. A consumer that needs the element boundaries refuses a process
// without the list; it never splits the line.
func (p *ProcessInfo) setCmdline(raw string, listable bool) {
	elems, bounded := procElements(raw)
	p.Cmdline = strings.TrimSpace(strings.Join(elems, " "))
	p.Argv = nil
	// The terminator's element is the last one, and empty: a redaction
	// that wrote into it (a secret flag as the final argument) leaves no
	// boundary the list can be trusted at.
	// Valid UTF-8 is checked on raw, before a mask can replace an invalid
	// byte with valid text.
	if !listable || !bounded || !utf8.ValidString(raw) || !strings.HasSuffix(raw, "\x00") || elems[len(elems)-1] != "" {
		return
	}
	p.Argv = argvMatching(elems[:len(elems)-1], p.Cmdline)
}

// setArgs is setCmdline for an argv the tracer holds as a slice (the setid
// broker's plan, an Endpoint Security event).
func (p *ProcessInfo) setArgs(args []string) {
	raw := strings.Join(args, "\x00")
	elems, bounded := procElements(raw)
	p.Cmdline = strings.TrimSpace(strings.Join(elems, " "))
	p.Argv = nil
	if bounded && utf8.ValidString(raw) {
		p.Argv = argvMatching(elems, p.Cmdline)
	}
}

// argvMatching is argv when its elements joined by one space, ends trimmed,
// are cmdline byte for byte and every element is valid UTF-8, and nil
// otherwise. encoding/json writes an invalid byte as U+FFFD, so the signed
// element would name another file than the one the process received
// ("caf\xe9.c" signs as "caf\uFFFD.c"). The cmdline is the reviewed,
// redacted record; the list may carry nothing it does not, so a scrub of the
// line that found what the scrub of the elements missed drops the list.
func argvMatching(argv []string, cmdline string) []string {
	if len(argv) == 0 || cmdline == "" || strings.TrimSpace(strings.Join(argv, " ")) != cmdline {
		return nil
	}
	for _, e := range argv {
		if !utf8.ValidString(e) {
			return nil
		}
	}
	return argv
}

// ArgvList is a traced process's argv, element by element. A record without
// one is an error, never a split of Cmdline: a producer before
// docs/design/planned/trace-argv-list.md, a truncated argv, and a list a
// redaction merged all leave the boundaries unknown, and a check that reads
// flags (vuln-scan-inventory-coverage.md section 6.4, check 2) must refuse.
func (p ProcessInfo) ArgvList() ([]string, error) {
	if len(p.Argv) == 0 {
		return nil, fmt.Errorf("process %d carries no argv list", p.ProcessID)
	}
	if argvMatching(p.Argv, p.Cmdline) == nil {
		return nil, fmt.Errorf("process %d's argv list does not join to its cmdline", p.ProcessID)
	}
	return slices.Clone(p.Argv), nil
}
