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

package fleetchange

import (
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// The corpus is the 221 secret-looking runs in the fleet audit log, read
// locally and never copied. Each case below is a synthetic value in the same
// shape: the key names, separators and value lengths of what the audit holds,
// with made-up values. Measured shapes (2026-11-03): a presigned S3 URL's
// X-Amz-Security-Token (800 to 1,500 bytes, in 386 argv), a shell
// "kcpassword=" assignment, "--password <word>", and one Bearer header.
// AWS_SHARED_CREDENTIALS_FILE=<path> is the one frequent non-secret.
func TestRedactStripsTheCorpusShapes(t *testing.T) {
	amz := strings.Repeat("IQoJb3JpZ2luX2VjE", 70) // 1,190 bytes, base64-shaped
	cases := []struct{ name, in, secret string }{
		{"presigned url query token",
			"curl -fsSL 'https://bucket.s3.amazonaws.com/o?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261103&X-Amz-Security-Token=" + amz + "&X-Amz-Signature=abcd' -o /tmp/o",
			amz},
		{"lowercase query token", "wget 'https://h/o?x-amz-security-token=" + amz + "&x=1'", amz},
		{"shell assignment", `sh -c 'kcpassword=hunter22x; printf %s "$kcpassword" | /usr/bin/kcpassword'`, "hunter22x"},
		{"flag with space", "sysadminctl -addUser ci -password hunt3r22 -admin", "hunt3r22"},
		{"flag with equals", "tool --api-key=sk-live-0123456789", "sk-live-0123456789"},
		{"bearer header", `curl -H 'Authorization: Bearer abcdef.0123456789' https://h/`, "abcdef.0123456789"},
		{"json member", `{"token": "tok-0123456789", "name": "x"}`, "tok-0123456789"},
		{"env assignment in argv", "env GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789 gh api", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"},
		{"aws access key id", "aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"},
		{"url userinfo", "git clone https://nkennedy:s3cr3tpw@github.com/x/y.git", "s3cr3tpw"},
		{"pem block", "printf '%s' '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----' > /root/.ssh/id",
			"b3BlbnNzaC1rZXktdjEAAAAA"},
		{"jwt", "echo eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "eyJzdWIiOiIxMjM0In0"},
		{"slack", "export SLACK=xoxb-1234567890-abcdefghij", "xoxb-1234567890-abcdefghij"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, n := Redact(c.in, nil)
			require.NotContains(t, out, c.secret, out)
			require.Contains(t, out, Redacted)
			require.Equal(t, 1, n, out)
		})
	}
}

func TestRedactKeepsOrdinaryText(t *testing.T) {
	for _, in := range []string{
		"grep -rn token src/",
		"env AWS_SHARED_CREDENTIALS_FILE=/root/.aws/credentials aws s3 ls",
		"MONKEY=banana PATH=/usr/bin:/bin sh",
		"launchctl print system/com.apple.tokend",
		"ls /etc/ssh/ssh_host_ed25519_key.pub",
		"git log --format=%H -1",
		"test -e /var/db/.AppleSetupDone && echo ok",
	} {
		out, n := Redact(in, nil)
		require.Equal(t, in, out)
		require.Equal(t, 0, n)
	}
}

// A secret the operator expanded from the environment into an argv is caught
// by its bytes, whatever name it travels under; a short value is not, so a
// "1" or "ci" never scrubs the record.
func TestRedactMasksKnownValuesAndIgnoresShortOnes(t *testing.T) {
	known := SensitiveEnvValues([]string{"GH_TOKEN=abcdefgh12345", "CI=1", "DEPLOY_PASSWORD=short", "HOME=/Users/x", "SIGNING_KEY_PATH=/k"})
	require.Equal(t, []string{"abcdefgh12345"}, known)
	out, n := Redact("curl -u x:abcdefgh12345 https://h/ && echo 1 short", known)
	require.Equal(t, "curl -u x:"+Redacted+" https://h/ && echo 1 short", out)
	require.Equal(t, 1, n)
	out, n = Redact("x abcdefgh12345678 y abcdefgh z", []string{"abcdefgh", "abcdefgh12345678"})
	require.Equal(t, "x "+Redacted+" y "+Redacted+" z", out, "overlapping known values mask as one span")
	require.Equal(t, 2, n)
	out, _ = Redact("abcdefghijklmnop", []string{"abcdefghij", "ghijklmnop"})
	require.Equal(t, Redacted, out)
}

func TestSensitiveKey(t *testing.T) {
	for k, want := range map[string]bool{
		"GITHUB_TOKEN": true, "X-Amz-Security-Token": true, "kcpassword": true, "api_key": true,
		"AWS_SHARED_CREDENTIALS_FILE": false, "SIGNING_KEY_PATH": false, "PATH": false, "MONKEY": false, "device-key": false,
	} {
		require.Equal(t, want, SensitiveKey(k), k)
	}
}

// A sensitive key masks from its separator to the end of the line, whatever
// the value's shape: no rule reads where a value ends, so no value shape can
// end it early. The cost, by design: what follows on that line is lost from
// the record. Every case here leaked under one of the value grammars review
// rounds 1 to 4 on #17086 tried.
func TestRedactMasksASensitiveKeyToTheEndOfItsLine(t *testing.T) {
	for _, c := range []struct{ in, known, want string }{
		{`{"credentials":{"value":"hunter22x"}}`, "", `{"credentials":` + Redacted},
		{`{"password":["hunter22x"]}`, "", `{"password":` + Redacted},
		{`{"password":"al\"pha beta"}`, "", `{"password":` + Redacted},
		{`{"password":"alpha beta`, "", Redacted}, // not YAML: fails closed
		{`kcpassword='alpha beta gamma'`, "", `kcpassword=` + Redacted},
		{`curl --token "al\" pha" https://h`, "", `curl --token ` + Redacted},
		{"tool --password-stdin --api-key=opaque-secret-0123", "", "tool --password-stdin " + Redacted},
		{"tool --password -hunter22x x", "", "tool --password " + Redacted},
		{"docker build --build-arg=DB_PASSWORD=opaque-value-1 .", "", "docker build --build-arg=DB_PASSWORD=" + Redacted},
		{"https://h/?set=api_key=opaque-value-1&x=1", "", "https://h/?set=api_key=" + Redacted},
		{"tool --secret-file=/run/s,password=hunter22x", "", "tool --secret-file=/run/s,password=" + Redacted},
		{"tool --token-file=password=hunter22x", "", "tool --token-file=password=" + Redacted},
		{"tool --token-file /p --password hunter22x", "", "tool --token-file /p --password " + Redacted},
		{"password=abcdefgh99tail x", "abcdefgh", "password=" + Redacted},
		{"password=hunter22x", "password", Redacted + "=" + Redacted},
		{`{"api_token":"tok-0123456789"}`, "api_token", `{"` + Redacted + `":` + Redacted},
		{"Authorization: Bearer abcdef.0123456789", "Bearer a", "Authorization: " + Redacted},
		{"a password=x\nb ok", "", "a password=" + Redacted + "\nb ok"},
	} {
		var known []string
		if c.known != "" {
			known = []string{c.known}
		}
		out, _ := Redact(c.in, known)
		require.Equal(t, c.want, out, c.in)
	}
}

// A value continued onto the next line runs on: a shell line ending in a
// backslash, and a JSON object or array opened under a sensitive key, masked
// until the brackets close. A value that starts on the next line is followed
// there, and a bracket inside a double-quoted string does not count.
func TestRedactFollowsAValueOntoTheNextLine(t *testing.T) {
	pretty := "{\n  \"credentials\": {\n    \"value\": \"hunter22x\"\n  },\n  \"user\": \"bob\"\n}"
	out, n := Redact(pretty, nil)
	require.Equal(t, "{\n  \"credentials\":"+Redacted+"\n  \"user\": \"bob\"\n}", out)
	require.Equal(t, 1, n)
	out, _ = Redact("password=\"al\\\nbeta\" x\nnext", nil)
	require.Equal(t, "password="+Redacted+"\nnext", out)

	// A value that starts on the next line is followed there.
	out, _ = Redact("{\n  \"password\":\n    \"hunter22x\",\n  \"user\": \"bob\"\n}", nil)
	require.NotContains(t, out, "hunter22x", out)
	require.Equal(t, "{\n  \"password\":"+Redacted+"\n  \"user\": \"bob\"\n}", out)
	// A bracket inside a string does not count toward the nesting.
	out, _ = Redact("{\n  \"credentials\": {\n    \"hint\": \"]\",\n    \"value\": \"hunter22x\"\n  },\n  \"user\": \"bob\"\n}", nil)
	require.NotContains(t, out, "hunter22x", out)
	require.Equal(t, "{\n  \"credentials\":"+Redacted+"\n  \"user\": \"bob\"\n}", out)
	// An escaped quote does not close the string.
	out, _ = Redact("{\"credentials\": {\n  \"hint\": \"\\\"}\",\n  \"value\": \"hunter22x\"\n}}\nok", nil)
	require.NotContains(t, out, "hunter22x", out)
	require.Equal(t, Redacted, out, "JSON then a line of text is not YAML: fails closed")
	// A quote inside the value cannot be shown to close one opened before the
	// key, so it opens a string that runs to its closing quote, past newlines,
	// or to the end of the text: masking more is the safe side.
	out, _ = Redact("echo \"password=x\"\nnext", nil)
	require.Equal(t, "echo \"password="+Redacted, out)
}

// A shell word can hold quoted segments anywhere, not only at its start, and a
// quoted segment can hold a raw newline: `--password pre"alpha<NL>hunter22x"`
// is one word whose value ends at the closing quote on the next line (#17086).
func TestRedactMasksAQuotedSegmentInsideAValue(t *testing.T) {
	for in, want := range map[string]string{
		"tool --password pre\"alpha\nhunter22x\"\nnext":  "tool --password " + Redacted + "\nnext",
		"tool --password pre'alpha\nhunter22x'\nnext":    "tool --password " + Redacted + "\nnext",
		"password=pre\"alpha\nhunter22x\" -v\nnext":      "password=" + Redacted + "\nnext",
		"export DB_TOKEN=a\"b\"c'd\nhunter22x'\nnext":    "export DB_TOKEN=" + Redacted + "\nnext",
		"tool --password pre\"a\\\"b\nhunter22x\"\nnext": "tool --password " + Redacted + "\nnext",
		"tool --password pre\"alpha\nhunter22x":          "tool --password " + Redacted,
	} {
		out, _ := Redact(in, nil)
		require.NotContains(t, out, "hunter22x", in)
		require.Equal(t, want, out, in)
	}
	for _, script := range []string{
		"tool --password pre\"alpha\nhunter22x\"\necho done",
		"tool --password pre'alpha\nhunter22x'\necho done",
	} {
		out, _ := RedactArgv([]string{"sh", "-c", script}, nil)
		require.NotContains(t, out[2], "hunter22x", script)
		require.Equal(t, "tool --password "+Redacted+"\necho done", out[2], script)
	}
}

// A quoted value may hold a raw newline (a shell string can): the mask runs
// to the closing quote, never stopping at the newline inside it.
func TestRedactMasksAMultilineQuotedValue(t *testing.T) {
	for in, want := range map[string]string{
		"password=\"alpha\nhunter22x\"\nnext":           "password=" + Redacted + "\nnext",
		"password='alpha\nhunter22x'\nnext":             "password=" + Redacted + "\nnext",
		"export DB_TOKEN=\"a\\\"b\nhunter22x\"\nnext":   "export DB_TOKEN=" + Redacted + "\nnext",
		"tool --password \"alpha\nhunter22x\" -v\nnext": "tool --password " + Redacted + "\nnext",
		"password=\"alpha\nhunter22x":                   "password=" + Redacted,
	} {
		out, _ := Redact(in, nil)
		require.NotContains(t, out, "hunter22x", in)
		require.Equal(t, want, out, in)
	}
	// The same through RedactArgv: an `sh -c` script is one element.
	out, _ := RedactArgv([]string{"sh", "-c", "tool --password \"alpha\nhunter22x\"\necho done"}, nil)
	require.Equal(t, []string{"sh", "-c", "tool --password " + Redacted + "\necho done"}, out)
	out, _ = RedactArgv([]string{"sh", "-c", "PASSWORD='alpha\nhunter22x' tool"}, nil)
	require.NotContains(t, out[2], "hunter22x")
}

// A YAML block scalar ("password: |" or ">-") holds its value on the lines
// after the indicator, indented past the key's line. The mask runs over every
// such line, blank lines inside included, and stops at the first line back at
// the key's indentation (#17086).
func TestRedactMasksAYAMLBlockScalarValue(t *testing.T) {
	for in, want := range map[string]string{
		"password: |\n  hunter22x\nuser: bob":                   "password:" + Redacted + "\nuser: bob",
		"password: >-\n  hunter22x\n  more\nuser: bob":          "password:" + Redacted + "\nuser: bob",
		"password: |+\n  a\n\n  hunter22x\n\nuser: bob":         "password:" + Redacted + "\n\nuser: bob",
		"password: |2\n   hunter22x\nuser: bob":                 "password:" + Redacted + "\nuser: bob",
		"password: | # pem\n  hunter22x\nuser: bob":             "password:" + Redacted + "\nuser: bob",
		"password: !!str |\n  hunter22x\nuser: bob":             "password:" + Redacted + "\nuser: bob",
		"db:\n  password: |\n    hunter22x\n  user: bob":        "db:\n  password:" + Redacted + "\n  user: bob",
		"- password: |\n    hunter22x\n- user: bob":             "- password:" + Redacted + "\n- user: bob",
		"password: |\n  hunter22x":                              "password:" + Redacted,
		"PRIVATE_KEY: |\n  -----x-----\n  hunter22x\nuser: bob": "PRIVATE_KEY:" + Redacted + "\nuser: bob",
	} {
		out, n := Redact(in, nil)
		require.NotContains(t, out, "hunter22x", in)
		require.Equal(t, want, out, in)
		require.Equal(t, 1, n, in)
	}
	// A comment before the value: YAML's value is on the next lines, so the mask
	// runs over the comment and on to the line that holds it (#17086).
	for in, want := range map[string]string{
		"password: # current credential\n  hunter22x\nuser: bob":   "password:" + Redacted + "\nuser: bob",
		"password: # a\n  # b\n  hunter22x\nuser: bob":             "password:" + Redacted + "\nuser: bob",
		"password: # pem\n  |\n  hunter22x\nuser: bob":             "password:" + Redacted + "\nuser: bob",
		"db:\n  password:   # rotated\n    hunter22x\n  user: bob": "db:\n  password:" + Redacted + "\n  user: bob",
		"password: hunter22x # trailing\nuser: bob":                "password:" + Redacted + "\nuser: bob",
	} {
		out, n := Redact(in, nil)
		require.NotContains(t, out, "hunter22x", in)
		require.Equal(t, want, out, in)
		require.Equal(t, 1, n, in)
	}
	// A '|' that is not a block indicator is not YAML: the text fails closed.
	out, _ := Redact("password: |x\n  next", nil)
	require.Equal(t, Redacted, out)
}

func TestRedactArgv(t *testing.T) {
	t.Run("a sensitive flag masks the rest of its element, or the next element", func(t *testing.T) {
		out, n := RedactArgv([]string{"tool", "--token=abc12345", "--password", "-hunter22x", "--password-stdin", "--dry-run", "x"}, nil)
		require.Equal(t, []string{"tool", "--token=" + Redacted, "--password", Redacted, "--password-stdin", Redacted, "x"}, out)
		require.Equal(t, 3, n)
	})
	t.Run("an inline value is masked whole, whatever bytes it holds", func(t *testing.T) {
		for in, want := range map[string]string{
			"--password=&hunter22x":   "--password=" + Redacted,
			"-password=;a b&c":        "-password=" + Redacted,
			"--api-key:'x\"y":         "--api-key:" + Redacted,
			"DB_PASSWORD=a&b\nc":      "DB_PASSWORD=" + Redacted,
			"--token-file=/a&b":       "--token-file=/a&b",
			"--name=password=a&b":     "--name=password=" + Redacted,
			"--build-arg=TOKEN=a&b&c": "--build-arg=TOKEN=" + Redacted,
		} {
			out, _ := RedactArgv([]string{"tool", in}, nil)
			require.Equal(t, []string{"tool", want}, out, in)
		}
	})
}

// URL userinfo is found in the original text like every other rule, so a
// mask that takes the '@' cannot leave a credential-bearing username behind.
func TestRedactURLUserinfo(t *testing.T) {
	const url = "https://secret-token-12345678:x@example.com/repo"
	out, _ := Redact("git clone "+url+" dst", nil)
	require.Equal(t, "git clone https://"+Redacted, out)
	for _, argv := range [][]string{{"git", "clone", url}, {"tool", "--remote=" + url}} {
		got, _ := RedactArgv(argv, nil)
		joined := strings.Join(got, " ")
		require.NotContains(t, joined, "secret-token-12345678", joined)
		require.NotContains(t, joined, ":x@", joined)
	}
	got, n := RedactArgv([]string{"curl", "-x", "http://u:my pw@proxy:3128", "https://h/"}, nil)
	require.Equal(t, []string{"curl", "-x", "http://" + Redacted + "@proxy:3128", "https://h/"}, got, "an argv element keeps a space inside its userinfo")
	require.Equal(t, 1, n)
	out, n = Redact("a https://u:p@h1/x b http://v:q@h2 c", nil)
	require.Equal(t, "a https://"+Redacted+"@h1/x b http://"+Redacted+"@h2 c", out)
	require.Equal(t, 2, n)
}

// Every sensitive key is evaluated on its own: a key inside the mask of an
// earlier one can have a value that runs past that mask's end. Here the
// password's value ends at the line, but "credentials" opens an object whose
// value runs on to the next line (#17086).
func TestRedactEvaluatesAKeyInsideAnEarlierMask(t *testing.T) {
	// "---" makes the trailing line a second YAML document, so the text parses.
	in := "{\"config\":{\"password\":\"x\"},\"credentials\":{\n  \"value\":\"hunter22x\"\n}}\n---\nnext"
	out, _ := Redact(in, nil)
	require.NotContains(t, out, "hunter22x", out)
	require.Contains(t, out, "next", out)
	got, _ := RedactArgv([]string{"sh", "-c", in}, nil)
	require.NotContains(t, got[2], "hunter22x", got[2])
}

// A flag's value can start with a multi-byte character: the mask starts at
// that character's first byte, so no byte of the secret is left and the
// output stays valid UTF-8 (#17086).
func TestRedactMasksAValueThatStartsWithAMultiByteRune(t *testing.T) {
	for _, in := range []string{"tool --password éhunter22x", "tool --password 秘hunter22x\nnext"} {
		out, _ := Redact(in, nil)
		require.True(t, utf8.ValidString(out), "%q", out)
		require.NotContains(t, out, "hunter22x", out)
		require.True(t, strings.HasPrefix(out, "tool --password "+Redacted), "%q", out)
		got, _ := RedactArgv([]string{"sh", "-c", in}, nil)
		require.True(t, utf8.ValidString(got[2]), "%q", got[2])
		require.NotContains(t, got[2], "hunter22x", got[2])
	}
}

// Every YAML layout a value can take under a sensitive key is masked whole.
// Review rounds 9 to 14 of #17086 each found one more layout a hand scanner
// missed (a comment, an indented mapping, an anchor, a multi-line plain
// scalar, a bracket in a comment), so YAML is read by a parser and this sweep
// is over the product of key shapes, decorations and value layouts. No secret
// survives any of them, and where the input is valid YAML the sibling after
// the value survives too: the parser placed the value, the text was not
// masked whole by failing closed.
func TestNoSensitiveValueSurvivesAnyDecorationInAnyLayout(t *testing.T) {
	decorations := []string{
		"", "# c\n    ", "&pw\n    ", "!!str\n    ", "&pw # c\n    ", "!t &pw\n    ", "&pw !t\n    ",
		"# a\n    # b\n    &pw\n    ", "&pw\n    # c\n    ", "!!str &pw # c\n    ", " &pw\n    # c\n    !t\n    ",
	}
	layouts := []string{
		"%sSECRET",
		"%s\n    - SECRET",
		"%s|\n    SECRET",
		"%s\n    user: bob\n    value: SECRET",
		"%s{\"value\":\n    \"SECRET\"}",
		"%s\"SECRET\"",
		"%sfirst\n    SECRET",
		"%s{ # }\n    value: SECRET\n    }",
		"%s[ # ]\n    SECRET\n    ]",
	}
	valid := 0
	for _, key := range []string{"password", "db_token", "credentials", "\"api_key\"", "svc:\n  secret"} {
		for _, d := range decorations {
			for _, l := range layouts {
				in := key + ": " + strings.ReplaceAll(strings.Replace(l, "%s", d, 1), "SECRET", "hunter22x") + "\nafter: kept"
				out, n := Redact(in, nil)
				require.NotContains(t, out, "hunter22x", in)
				require.Positive(t, n, in)
				var doc yaml.Node
				if yaml.Unmarshal([]byte(in), &doc) == nil {
					valid++
					require.True(t, strings.HasSuffix(out, "\nafter: kept"), "%q\n=> %q", in, out)
				}
			}
		}
	}
	require.Greater(t, valid, 5*11*9/2, "most of the grid is valid YAML, so the parser and not fail-closed is under test")
}

// The second layer: a value an alias points at is masked where its anchor
// defines it, and text that holds a sensitive key with ':' but is not YAML is
// masked whole.
func TestRedactYAMLAliasesAndFailsClosed(t *testing.T) {
	out, _ := Redact("base: &a hunter22x\npassword: *a\nafter: kept", nil)
	require.NotContains(t, out, "hunter22x", out)
	require.True(t, strings.HasSuffix(out, "\nafter: kept"), out)

	out, n := Redact("log: password: first\n  hunter22x\n: :", nil)
	require.Equal(t, Redacted, out)
	require.Equal(t, 1, n)

	// Text without a sensitive key and ':' is not read as YAML at all.
	in := "a: b: c\nnot yaml ["
	out, n = Redact(in, nil)
	require.Equal(t, in, out)
	require.Equal(t, 0, n)
}

// Nested sensitive keys are masked once, by the outermost: a deep chain stays
// linear. 2,000 levels is the shape a quadratic walk shows on.
func TestRedactYAMLNestedSensitiveKeysStayLinear(t *testing.T) {
	in := strings.Repeat("{password: ", 2000) + "hunter22x" + strings.Repeat("}", 2000) + "\nafter: kept"
	out, n := Redact("root: "+in, nil)
	require.NotContains(t, out, "hunter22x")
	require.Equal(t, 1, n)
}

// Every spelling of a mapping's key-to-value separator reaches the parser: no
// layout that puts bytes between a sensitive key and its ':' (an explicit "?"
// key, a comment, a tag or an alias, a newline in JSON) lets the value pass
// because the gate only looked for "key:" (#17086).
func TestNoSensitiveMappingLayoutSkipsTheYAMLReading(t *testing.T) {
	layouts := []string{
		"? password\n: hunter22x",
		"? password # c\n: hunter22x",
		"? !!str password\n: hunter22x",
		"? \"password\"\n: hunter22x",
		"? &k password\n: hunter22x\nn: *k",
		"- &k password\n- ? *k\n  : hunter22x",
		"{\"password\"\n:\n\"hunter22x\"}",
		"{\"password\" # c\n: \"hunter22x\"}",
		"password\t:\thunter22x",
		"\"password\"\n  : hunter22x",
	}
	for _, in := range layouts {
		out, n := Redact(in+"\nafter: kept", nil)
		require.NotContains(t, out, "hunter22x", in)
		require.Positive(t, n, in)
	}
}

// No line of repeated sensitive keys costs more than linear time, whatever
// brackets and quotes sit between them. Each shape is a megabyte; the old
// per-key rescan took tens of billions of byte visits on the first.
func TestNoRepeatedKeyShapeIsQuadratic(t *testing.T) {
	shapes := []string{"password=x ", "password=\"x\" ", "password=[ ", "password=] ", "password={x} ", "password='x' ", "--password x "}
	for _, unit := range shapes {
		in := strings.Repeat(unit, (1<<20)/len(unit))
		start := time.Now()
		out, n := Redact(in, nil)
		took := time.Since(start)
		require.Positive(t, n, unit)
		require.NotContains(t, out, "password=x", unit)
		require.Less(t, took, 5*time.Second, "%q: %v for %d bytes", unit, took, len(in))
	}
	// And the same repeated across lines, each its own value.
	in := strings.Repeat("password=x y z\n", 70000)
	out, n := Redact(in, nil)
	require.Equal(t, 70000, n)
	require.NotContains(t, out, "x y z")
}

// No repeated-key shape allocates more than a small multiple of its input:
// time alone passed while the per-key depth table was sized to the rest of the
// text, ~147 GB of cumulative allocation for 1 MB of input (Codex, 2026-11-11).
func TestNoRepeatedKeyShapeAllocatesQuadratically(t *testing.T) {
	shapes := []string{"password=x y z\n", "password=x\n", "token: abc\n", "--password x\n", "{\"password\": \"x\"}\n", "password=[ \n", "password='x\ny'\n"}
	for _, unit := range shapes {
		in := strings.Repeat(unit, 70000)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, n := Redact(in, nil)
		runtime.ReadMemStats(&after)
		require.Positive(t, n, unit)
		alloc := after.TotalAlloc - before.TotalAlloc
		require.Less(t, alloc, uint64(200*len(in)), "%q: %d bytes allocated for %d bytes of input", unit, alloc, len(in))
	}
}

// A sensitive key written with an escape names its word only after decoding.
// Every spelling of "password" through a \u, \U or \x escape, in a JSON or a
// YAML double-quoted key, flow or block, is masked.
func TestNoEscapedSensitiveKeyEscapesTheYAMLReading(t *testing.T) {
	spellings := []string{`\u0070assword`, `pass\u0077ord`, `\x70assword`, `\U00000070assword`, `\u0070\u0061\u0073\u0073\u0077\u006frd`}
	layouts := []string{`{"%s":"hunter22x"}`, `{"%s": "hunter22x", "n": 1}`, "\"%s\": hunter22x", "a:\n  \"%s\": hunter22x"}
	for _, sp := range spellings {
		for _, l := range layouts {
			in := strings.Replace(l, "%s", sp, 1)
			out, n := Redact(in+"\nafter: kept", nil)
			require.NotContains(t, out, "hunter22x", in)
			require.Positive(t, n, in)
		}
	}
}
