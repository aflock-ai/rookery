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

package cilockd

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// ci_run's request (docs/design/planned/cilockd-agent-led-gates.md section 3).
// Every check here is safety, none is grading: whether the command satisfies
// a policy is Pushgate's to say at the push.

// ciName is the shape of an attestor name and of an attestor option name:
// cilock registers lowercase, dashed names, and nothing shaped like a flag
// reaches its command line.
var ciName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

// ciEnvDenied says whether the agent may not set name. PATH, HOME, TMPDIR and
// the loader variables select what executes; CILOCK_*, the TLS trust files,
// the proxies and GODEBUG steer `cilock run` itself, which reads the same
// environment as it signs and uploads; GIT_* (GIT_DIR, GIT_WORK_TREE, ...)
// would point the git attestor at another checkout than the verified one.
func ciEnvDenied(name string) bool {
	switch name {
	case "PATH", "HOME", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR", "GODEBUG",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
		return true
	}
	return strings.HasPrefix(name, "LD_") || strings.HasPrefix(name, "DYLD_") || strings.HasPrefix(name, "CILOCK_") ||
		strings.HasPrefix(name, "GIT_")
}

// runArgs parses ci_run's members and holds each to its bounds. Any failure
// refuses the whole request: nothing is dropped or defaulted.
func runArgs(raw json.RawMessage) (CIRequest, int, bool) {
	var argv *[]*string
	var atts *[]json.RawMessage
	var step *string
	var env *json.RawMessage
	var wait *int
	if decodeCIArgs(raw, map[string]any{"argv": &argv, "attestors": &atts, "step": &step, "env": &env, fieldWaitMS: &wait}) != nil || argv == nil {
		return CIRequest{}, 0, false
	}
	var req CIRequest
	var ok bool
	if req.Argv, ok = checkArgv(*argv); !ok {
		return CIRequest{}, 0, false
	}
	if atts != nil {
		if req.Attestors, ok = checkAttestors(*atts); !ok {
			return CIRequest{}, 0, false
		}
	}
	if step != nil {
		if *step == "" || len(*step) > maxCIStepName || !safeText(*step) {
			return CIRequest{}, 0, false
		}
		req.Step = *step
	}
	if env != nil {
		if req.Env, ok = checkEnv(*env); !ok {
			return CIRequest{}, 0, false
		}
	}
	if wait == nil {
		return req, 0, true
	}
	if *wait < 0 || *wait > maxCIWaitMS {
		return CIRequest{}, 0, false
	}
	return req, *wait, true
}

// checkEnv decodes the agent's extra environment: well-formed names that
// ciEnvDenied admits, string values.
func checkEnv(raw json.RawMessage) (map[string]string, bool) {
	m, err := strictStringMap(raw, maxCIEnv)
	if err != nil {
		return nil, false
	}
	for n := range m {
		if !ciEnvName.MatchString(n) || ciEnvDenied(n) {
			return nil, false
		}
	}
	return m, true
}

// exactJSONText says whether every string in raw decodes to exactly the text
// sent: the bytes are valid UTF-8 and no \u escape names a lone surrogate.
// encoding/json replaces both with U+FFFD before any check could see them, so
// this reads the raw bytes before decoding (#25802). It walks escapes in order,
// so an escaped backslash is never read as the start of a \u escape; a
// backslash outside a string is a syntax error the decoder refuses anyway.
func exactJSONText(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		r, ok := jsonEscape(raw, i)
		switch {
		case !ok:
			return false
		case r < 0:
			i++ // a one-character escape
		case utf16.IsSurrogate(r):
			lo, ok := jsonEscape(raw, i+6)
			if !ok || r >= 0xdc00 || lo < 0xdc00 || lo > 0xdfff {
				return false
			}
			i += 11
		default:
			i += 5
		}
	}
	return true
}

// jsonEscape reads the escape at raw[i] (a backslash): the code unit of a \u
// escape, -1 for any other escape, and false for a truncated one.
func jsonEscape(raw []byte, i int) (rune, bool) {
	if i+1 >= len(raw) || raw[i] != '\\' {
		return 0, false
	}
	if raw[i+1] != 'u' {
		return -1, true
	}
	if i+6 > len(raw) {
		return 0, false
	}
	n, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 16)
	if err != nil {
		return 0, false
	}
	return rune(n), true
}

// safeText is valid UTF-8 with no NUL.
func safeText(s string) bool { return utf8.ValidString(s) && !strings.ContainsRune(s, 0) }

// checkArgv holds argv to 1..maxCIArgv elements of at most maxCIArg bytes
// each. argv[0] is a bare name found on the operator's PATH or a clean
// absolute path, never a relative path, which would name a file the checkout
// chooses, and never a flag.
func checkArgv(in []*string) ([]string, bool) {
	if len(in) == 0 || len(in) > maxCIArgv {
		return nil, false
	}
	out := make([]string, len(in))
	for i, a := range in {
		if a == nil || len(*a) > maxCIArg || !safeText(*a) {
			return nil, false
		}
		out[i] = *a
	}
	a0 := out[0]
	if a0 == "" || strings.HasPrefix(a0, "-") {
		return nil, false
	}
	if strings.ContainsAny(a0, `/\`) && (!filepath.IsAbs(a0) || filepath.Clean(a0) != a0) {
		return nil, false
	}
	return out, true
}

// registered says whether cilock's registry has every attestor atts names and
// every option given to each, looked up under that attestor: the flag
// --attestor-git-changes-target-ref is git-changes' target-ref, and reached as
// git's changes-target-ref it is an option git does not have. With no registry
// only a request naming no attestor passes.
func registered(has AttestorRegistry, atts []CIAttestor) bool {
	if len(atts) == 0 {
		return true
	}
	if has == nil {
		return false
	}
	for _, a := range atts {
		if !has(a.Name, "") {
			return false
		}
		for k := range a.Options {
			if !has(a.Name, k) {
				return false
			}
		}
	}
	return true
}

// checkAttestors decodes each attestor as exactly {name, options}. Names are
// unique; options are a strict string map whose values have a safe shape.
// Whether cilock registers a name or an option is checked by registered.
func checkAttestors(in []json.RawMessage) ([]CIAttestor, bool) {
	if len(in) > maxCIAttestors {
		return nil, false
	}
	seen := map[string]bool{}
	out := make([]CIAttestor, 0, len(in))
	for _, raw := range in {
		var name *string
		var opts *json.RawMessage
		if decodeCIArgs(raw, map[string]any{fieldName: &name, "options": &opts}) != nil || name == nil ||
			!ciName.MatchString(*name) || seen[*name] {
			return nil, false
		}
		seen[*name] = true
		a := CIAttestor{Name: *name}
		if opts != nil {
			m, err := strictStringMap(*opts, maxCIOptions)
			if err != nil {
				return nil, false
			}
			for k, v := range m {
				if !ciName.MatchString(k) || !safeOptionValue(v) {
					return nil, false
				}
			}
			a.Options = m
		}
		out = append(out, a)
	}
	return out, true
}

// safeOptionValue refuses a value that could read as a flag, a path outside
// the checkout (absolute, a drive or UNC path, or one with a ".." element in
// either separator), or that carries a NUL. cilockd does not know which
// options are paths, so every value is held to it.
func safeOptionValue(v string) bool {
	if len(v) > maxCIArg || !safeText(v) || strings.HasPrefix(v, "-") {
		return false
	}
	if filepath.IsAbs(v) || strings.HasPrefix(v, "/") || strings.HasPrefix(v, `\`) || filepath.VolumeName(v) != "" ||
		(len(v) >= 2 && v[1] == ':' && (v[0]|0x20) >= 'a' && (v[0]|0x20) <= 'z') {
		return false
	}
	for _, el := range strings.FieldsFunc(v, func(r rune) bool { return r == '/' || r == '\\' }) {
		if el == ".." {
			return false
		}
	}
	return true
}

// strictStringMap reads a JSON object of at most max members whose values are
// all strings, each name at most once. encoding/json alone keeps the last of a
// duplicate and turns null into "", so the object is walked by token.
func strictStringMap(raw json.RawMessage, max int) (map[string]string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	out := map[string]string{}
	for dec.More() {
		tok, err := dec.Token()
		name, ok := tok.(string)
		if err != nil || !ok {
			return nil, errors.New("bad member name")
		}
		if _, dup := out[name]; dup || len(out) == max {
			return nil, errors.New("repeated member or too many")
		}
		tok, err = dec.Token()
		val, ok := tok.(string)
		if err != nil || !ok || len(val) > maxCIArg || !safeText(val) {
			return nil, errors.New("not a bounded string")
		}
		out[name] = val
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errors.New("unterminated object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	return out, nil
}
