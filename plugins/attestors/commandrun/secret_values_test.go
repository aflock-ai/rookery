// jade:ring local
//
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
	"encoding/base64"
	"fmt"
	"math/rand"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

func stdB64(v string) string { return base64.StdEncoding.EncodeToString([]byte(v)) }
func urlB64(v string) string { return base64.URLEncoding.EncodeToString([]byte(v)) }

// pctEncode escapes every byte but the RFC 3986 unreserved ones, written here
// and not shared with the code under test.
func pctEncode(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// testForms are the spellings a test echoes a value in, labelled.
func testForms(v string) [][2]string {
	return [][2]string{
		{"raw", v},
		{"std", stdB64(v)},
		{"url", urlB64(v)},
		{"pct", pctEncode(v)},
	}
}

// TestAttestScrubsEnvSecretsInEveryEncoding runs the real attestor. DEPLOY_KEY
// is flagged by the shared default list (the *KEY* word rule) and ZZ_BLOB only
// by --env-add-sensitive-key, so neither is in main's own name list. Each
// value is echoed raw, as base64 (standard and URL-safe) and percent-encoded,
// to stdout, to stderr, on argv and inside an `sh -c` script. Only the secret
// bytes may change.
func TestAttestScrubsEnvSecretsInEveryEncoding(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell")
	}
	secrets := map[string]string{
		"DEPLOY_KEY": "dk/Zq+9x=ab~!hello",
		"ZZ_BLOB":    "blob>value/Q+7=xyz?",
	}
	for k, v := range secrets {
		t.Setenv(k, v)
	}
	var in, want []string
	for _, v := range secrets {
		for _, f := range testForms(v) {
			in = append(in, f[0]+": "+f[1])
			want = append(want, f[0]+": "+redactedOutputValue)
		}
	}
	script := "echo before"
	for _, line := range in {
		script += "; echo '" + line + "'"
	}
	script += "; echo '" + strings.Join(in[:2], "|") + "' 1>&2"
	wantScript := "echo before"
	for _, line := range want {
		wantScript += "; echo '" + line + "'"
	}
	stderrWant := want[:2]
	wantScript += "; echo '" + strings.Join(stderrWant, "|") + "' 1>&2"

	actx, err := attestation.NewContext("secret-values", []attestation.Attestor{},
		attestation.WithWorkingDir(t.TempDir()),
		attestation.WithEnvAdditionalKeys([]string{"ZZ_BLOB"}))
	if err != nil {
		t.Fatalf("NewContext: %v", err)
	}
	argv := append([]string{"sh", "-c", script, "sh"}, in...)
	rc := New(WithCommand(argv), WithSilent(true))
	if err := rc.Attest(actx); err != nil {
		t.Fatalf("Attest: %v", err)
	}

	wantOut := "before\n" + strings.Join(want, "\n") + "\n"
	if rc.Stdout != wantOut {
		t.Errorf("Stdout = %q\nwant     %q", rc.Stdout, wantOut)
	}
	if w := strings.Join(stderrWant, "|") + "\n"; rc.Stderr != w {
		t.Errorf("Stderr = %q, want %q", rc.Stderr, w)
	}
	wantCmd := append([]string{"sh", "-c", wantScript, "sh"}, want...)
	if strings.Join(rc.Cmd, "\x00") != strings.Join(wantCmd, "\x00") {
		t.Errorf("Cmd = %q\nwant  %q", rc.Cmd, wantCmd)
	}
	body, _, err := MarshalV02WithSections(rc.ToV02())
	if err != nil {
		t.Fatalf("MarshalV02WithSections: %v", err)
	}
	for _, v := range secrets {
		for _, f := range testForms(v) {
			if strings.Contains(string(body), f[1]) {
				t.Errorf("%s form %q leaked into the signed predicate", f[0], f[1])
			}
		}
	}
}

// TestSecretValuesScrubsTracedCmdlines covers the third sink: a traced
// process's Cmdline goes through the same pass.
func TestSecretValuesScrubsTracedCmdlines(t *testing.T) {
	t.Setenv("DEPLOY_KEY", "dk/Zq+9x=ab~!hello")
	actx, err := attestation.NewContext("secret-values", []attestation.Attestor{})
	if err != nil {
		t.Fatalf("NewContext: %v", err)
	}
	rc := &CommandRun{secrets: newSecretValues(actx), Processes: []ProcessInfo{
		{Cmdline: "curl --data " + pctEncode("dk/Zq+9x=ab~!hello") + " -v"},
		{Cmdline: "make -j4"},
	}}
	rc.redactRecordedCommand()
	if got, want := rc.Processes[0].Cmdline, "curl --data "+redactedOutputValue+" -v"; got != want {
		t.Errorf("Cmdline = %q, want %q", got, want)
	}
	if got := rc.Processes[1].Cmdline; got != "make -j4" {
		t.Errorf("innocent Cmdline changed: %q", got)
	}
}

// TestSecretValuesShortAndMultiline pins two documented rules: a value under 8
// bytes is not matched, and a multi-line value is matched as a whole.
func TestSecretValuesShortAndMultiline(t *testing.T) {
	pem := "-----BEGIN KEY-----\nabcdefgh12345678\n-----END KEY-----"
	s := newSecretValuesFromEnv([]string{"SHORT_TOKEN=hunter2", "DEPLOY_KEY=" + pem}, nil, nil)
	if got := s.scrub("pw hunter2"); got != "pw hunter2" {
		t.Errorf("short value was scrubbed: %q", got)
	}
	if got, want := s.scrub("a "+pem+" b"), "a "+redactedOutputValue+" b"; got != want {
		t.Errorf("multi-line: got %q want %q", got, want)
	}
	if got := s.scrub("abcdefgh12345678"); got != "abcdefgh12345678" {
		t.Errorf("one line of a multi-line value must not match alone: %q", got)
	}
	// Percent-escapes in lower-case hex, in a value that has capitals.
	if got, want := newSecretValuesFromEnv([]string{"DEPLOY_KEY=AbcD+12345"}, nil, nil).scrub("x=AbcD%2b12345 y=abcd%2b12345"), "x="+redactedOutputValue+" y=abcd%2b12345"; got != want {
		t.Errorf("lower-hex escape: got %q want %q", got, want)
	}
	// Eight identical bytes match at every byte of a long run: one replacement.
	if got, want := newSecretValuesFromEnv([]string{"DEPLOY_KEY=aaaaaaaa"}, nil, nil).scrub("-"+strings.Repeat("a", 1000)+"-"), "-"+redactedOutputValue+"-"; got != want {
		t.Errorf("run of matches: got %q want %q", got, want)
	}
	var none *secretValues
	if none.scrub("x") != "x" {
		t.Error("nil secretValues must be the identity")
	}
}

// TestSecretValuesProperty states the invariant directly. Random filler, drawn
// from bytes no spelling of a secret contains, is cut by secrets in random
// spellings (adjacent ones included): no secret survives, and every other
// byte is unchanged. Adjacent secrets are one replacement.
func TestSecretValuesProperty(t *testing.T) {
	const valAlpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/+=_-.~!"
	const fillAlpha = " \n\x00\xff#|\t"
	for seed := int64(0); seed < 300; seed++ {
		rng := rand.New(rand.NewSource(seed))
		var env []string
		var vals []string
		for i := 0; i < 1+rng.Intn(3); i++ {
			b := make([]byte, 8+rng.Intn(24))
			for j := range b {
				b[j] = valAlpha[rng.Intn(len(valAlpha))]
			}
			vals = append(vals, string(b))
			env = append(env, "S"+string(rune('A'+i))+"_TOKEN="+string(b))
		}
		s := newSecretValuesFromEnv(env, nil, nil)
		var in, want strings.Builder
		prevSecret := false
		for i := 0; i < 1+rng.Intn(12); i++ {
			if rng.Intn(3) > 0 { // filler, possibly empty
				f := make([]byte, rng.Intn(6))
				for j := range f {
					f[j] = fillAlpha[rng.Intn(len(fillAlpha))]
				}
				in.Write(f)
				want.Write(f)
				prevSecret = prevSecret && len(f) == 0
			}
			forms := testForms(vals[rng.Intn(len(vals))])
			in.WriteString(forms[rng.Intn(len(forms))][1])
			if !prevSecret {
				want.WriteString(redactedOutputValue)
			}
			prevSecret = true
		}
		if got := s.scrub(in.String()); got != want.String() {
			t.Fatalf("seed %d: scrub(%q)\n got %q\nwant %q", seed, in.String(), got, want.String())
		}
	}
}

// TestSecretValuesBasicCredential: the base64 of user:SECRET after "Basic " goes
// whole, as "curl -u deploy:$REGISTRY_PASSWORD -v" prints it; the base64 of a
// pair without a secret is left alone.
func TestSecretValuesBasicCredential(t *testing.T) {
	const pw = "reg-pass/9+Zq7"
	s := newSecretValuesFromEnv([]string{"REGISTRY_PASSWORD=" + pw}, nil, nil)
	std := func(v string) string { return base64.StdEncoding.EncodeToString([]byte(v)) }
	raw := func(v string) string { return strings.TrimRight(std(v), "=") }
	line := func(tok string) string {
		return "> GET /v2/ HTTP/1.1\r\n> authorization:  bAsIc  " + tok + "\r\n> Accept: */*\n"
	}
	for _, tok := range []string{std("deploy:" + pw), raw("deploy:" + pw), std("a:b:" + pw + "tail")} {
		if got, want := s.scrub(line(tok)), line(redactedOutputValue); got != want {
			t.Errorf("Basic %q: got %q want %q", tok, got, want)
		}
	}
	for _, tok := range []string{std("deploy:hunter22"), std("nocolonhere" + pw), "!!notbase64", "dXNlcjpwYXNz"} {
		if got := s.scrub(line(tok)); got != line(tok) {
			t.Errorf("Basic %q must be untouched: got %q", tok, got)
		}
	}
	// The secret in the user field, as "curl -u $GITHUB_TOKEN:x-oauth-basic"
	// sends it. Written with a prefix so the plain pass's own base64 of the
	// value, which would match a bare one at offset 0, does not.
	for _, tok := range []string{std("svc-" + pw + ":x-oauth-basic"), raw("svc-" + pw + ":")} {
		if got, want := s.scrub(line(tok)), line(redactedOutputValue); got != want {
			t.Errorf("secret as user, Basic %q: got %q want %q", tok, got, want)
		}
	}
	// Bare, the plain pass takes the value's own base64 and nothing of it stays.
	if got := s.scrub(line(std(pw + ":x-oauth-basic"))); strings.Contains(got, "cmVnLXBhc3Mv") {
		t.Errorf("bare secret as user survived: %q", got)
	}
	// A longer secret value that holds Basic text is still masked whole.
	long := "hdr Basic " + std("deploy:hunter22") + " and more-secret-tail"
	sl := newSecretValuesFromEnv([]string{"HDR_TOKEN=" + long}, nil, nil)
	if got, want := sl.scrub("x "+long+" y"), "x "+redactedOutputValue+" y"; got != want {
		t.Errorf("long value holding Basic text: got %q want %q", got, want)
	}
	t.Setenv("REGISTRY_PASSWORD", pw)
	actx, err := attestation.NewContext("basic", []attestation.Attestor{})
	if err != nil {
		t.Fatalf("NewContext: %v", err)
	}
	hdr := func(tok string) string { return "curl -H 'Authorization: Basic " + tok + "' https://reg.example/v2/" }
	rc := &CommandRun{secrets: newSecretValues(actx), Processes: []ProcessInfo{{Cmdline: hdr(std("deploy:" + pw))}, {Cmdline: hdr(std("deploy:hunter22"))}}}
	rc.redactRecordedCommand()
	if got, want := rc.Processes[0].Cmdline, hdr(redactedOutputValue); got != want {
		t.Errorf("traced Cmdline = %q, want %q", got, want)
	}
	if got, want := rc.Processes[1].Cmdline, hdr(std("deploy:hunter22")); got != want {
		t.Errorf("non-secret Basic changed: %q", got)
	}
}

// TestSecretValuesBasicBothFieldsSecret is the case the exact-value pass used to
// break: the user is an aligned base64 prefix, the password is secret too, and
// the tail left behind decoded to ":" + the password.
func TestSecretValuesBasicBothFieldsSecret(t *testing.T) {
	s := newSecretValuesFromEnv([]string{"SVC_USER_TOKEN=abcdefghi", "SVC_PASSWORD=pw-secret-value-77"}, nil, nil)
	in := "Authorization: Basic YWJjZGVmZ2hpOnB3LXNlY3JldC12YWx1ZS03Nw==\n"
	if got, want := s.scrub(in), "Authorization: Basic "+redactedOutputValue+"\n"; got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

// TestSecretValuesBasicProperty: random user:pass pairs, either, both or
// neither secret, the user at all three base64 alignments. A pair with a
// secret in either field loses its whole run; a pair with none is untouched.
func TestSecretValuesBasicProperty(t *testing.T) {
	const secAlpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	const freeAlpha = "qrstuvwxyz"
	pick := func(rng *rand.Rand, alpha string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alpha[rng.Intn(len(alpha))]
		}
		return string(b)
	}
	for seed := int64(0); seed < 400; seed++ {
		rng := rand.New(rand.NewSource(seed))
		userSecret, passSecret := pick(rng, secAlpha, 8+rng.Intn(10)), pick(rng, secAlpha, 8+rng.Intn(10))
		s := newSecretValuesFromEnv([]string{"U_TOKEN=" + userSecret, "P_PASSWORD=" + passSecret}, nil, nil)
		user, pass := pick(rng, freeAlpha, 1+rng.Intn(8)), pick(rng, freeAlpha, rng.Intn(10))
		secret := false
		if rng.Intn(2) == 0 {
			user = pick(rng, freeAlpha, rng.Intn(3)) + userSecret + pick(rng, freeAlpha, rng.Intn(3))
			secret = true
		}
		if rng.Intn(2) == 0 {
			pass = pick(rng, freeAlpha, rng.Intn(3)) + passSecret
			secret = true
		}
		tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		if rng.Intn(2) == 0 {
			tok = strings.TrimRight(tok, "=")
		}
		in := "> Authorization: Basic " + tok + "\r\n"
		want := in
		if secret {
			want = "> Authorization: Basic " + redactedOutputValue + "\r\n"
		}
		if got := s.scrub(in); got != want {
			t.Fatalf("seed %d user=%q pass=%q: scrub(%q)\n got %q\nwant %q", seed, user, pass, in, got, want)
		}
	}
}

// wrapAt breaks s into lines of width with nl, as base64(1) does (no break
// after the last line).
func wrapAt(s string, width int, nl string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += width {
		if i > 0 {
			b.WriteString(nl)
		}
		b.WriteString(s[i:min(i+width, len(s))])
	}
	return b.String()
}

// TestSecretValuesWrappedBase64: a 106-byte secret is 144 base64 characters,
// which base64(1) writes on two lines at 76 columns. The whole wrapped block
// goes, line break included, and the text around it is unchanged.
func TestSecretValuesWrappedBase64(t *testing.T) {
	secret := strings.Repeat("k3y/ab+", 15) + "Z" // 106 bytes
	if len(secret) != 106 {
		t.Fatalf("fixture is %d bytes", len(secret))
	}
	s := newSecretValuesFromEnv([]string{"DEPLOY_KEY=" + secret}, nil, nil)
	other := newSecretValuesFromEnv([]string{"DEPLOY_KEY=" + strings.Repeat("o", 106)}, nil, nil)
	for name, enc := range map[string]*base64.Encoding{"std": base64.StdEncoding, "url": base64.URLEncoding, "raw": base64.RawStdEncoding} {
		b := enc.EncodeToString([]byte(secret))
		for _, c := range []struct {
			width int
			nl    string
		}{{76, "\n"}, {64, "\n"}, {76, "\r\n"}, {20, "\n"}} {
			in := "dump:\n" + wrapAt(b, c.width, c.nl) + "\nend\n"
			if got, want := s.scrub(in), "dump:\n"+redactedOutputValue+"\nend\n"; got != want {
				t.Errorf("%s width %d %q: got %q want %q", name, c.width, c.nl, got, want)
			}
			if got := other.scrub(in); got != in {
				t.Errorf("%s width %d: another secret's scrub changed the text: %q", name, c.width, got)
			}
		}
	}
}

// TestAttestScrubsWrappedBase64FromBase64Tool runs the real attestor over a
// secret piped through base64(1), at its default width and at -w 64.
func TestAttestScrubsWrappedBase64FromBase64Tool(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell")
	}
	if exec.Command("sh", "-c", "printf x | base64 -w 64").Run() != nil {
		t.Skip("base64 here has no -w (GNU coreutils)")
	}
	secret := strings.Repeat("deploy-key/abc+", 7) + "Z" // 106 bytes
	t.Setenv("DEPLOY_KEY", secret)
	for _, cmd := range []string{`printf %s "$DEPLOY_KEY" | base64`, `printf %s "$DEPLOY_KEY" | base64 -w 64`} {
		actx, err := attestation.NewContext("wrapped", []attestation.Attestor{}, attestation.WithWorkingDir(t.TempDir()))
		if err != nil {
			t.Fatalf("NewContext: %v", err)
		}
		rc := New(WithCommand([]string{"sh", "-c", "echo head; " + cmd + "; echo tail"}), WithSilent(true))
		if err := rc.Attest(actx); err != nil {
			t.Fatalf("Attest: %v", err)
		}
		if want := "head\n" + redactedOutputValue + "\ntail\n"; rc.Stdout != want {
			t.Errorf("%s: Stdout = %q, want %q", cmd, rc.Stdout, want)
		}
	}
}

// TestSecretValuesWrappedProperty: random secrets of 20 to 200 bytes, base64 in
// a random spelling wrapped at a random width with LF or CRLF, between filler
// lines. The block is one replacement and every other byte is unchanged.
func TestSecretValuesWrappedProperty(t *testing.T) {
	const fillAlpha = " \n\x00\xff#|\t"
	encs := []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding}
	for seed := int64(0); seed < 300; seed++ {
		rng := rand.New(rand.NewSource(seed))
		sec := make([]byte, 20+rng.Intn(181))
		for i := range sec {
			sec[i] = byte('!' + rng.Intn(94))
		}
		filler := func() string {
			f := make([]byte, rng.Intn(5))
			for i := range f {
				f[i] = fillAlpha[rng.Intn(len(fillAlpha))]
			}
			return string(f)
		}
		nl := []string{"\n", "\r\n"}[rng.Intn(2)]
		block := wrapAt(encs[rng.Intn(len(encs))].EncodeToString(sec), 8+rng.Intn(90), nl)
		pre, post := filler(), filler()
		s := newSecretValuesFromEnv([]string{"W_TOKEN=" + string(sec)}, nil, nil)
		in := pre + block + post
		if got, want := s.scrub(in), pre+redactedOutputValue+post; got != want {
			t.Fatalf("seed %d: scrub(%q)\n got %q\nwant %q", seed, in, got, want)
		}
	}
}

// scrubLargeLogAllocs scrubs a 50 MiB log of short lines with no secret in it
// and returns the bytes allocated and the input size. Memory is allocated per
// recorded byte on a build box, so the pass may not copy or index the text.
func scrubLargeLogAllocs(tb testing.TB) (alloc uint64, input int) {
	line := "2026-11-22T00:00:00Z step 41/99 compiling pkg/internal/thing (cached)\n"
	log := strings.Repeat(line, 50<<20/len(line))
	s := newSecretValuesFromEnv([]string{"DEPLOY_KEY=" + strings.Repeat("k3y/ab+", 15) + "Z", "API_TOKEN=abcdefghijkl"}, nil, nil)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if got := s.scrub(log); len(got) != len(log) {
		tb.Fatalf("a log with no secret changed length: %d != %d", len(got), len(log))
	}
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, len(log)
}

func TestSecretValuesScrubLargeLogMemory(t *testing.T) {
	if alloc, n := scrubLargeLogAllocs(t); alloc > 2*uint64(n) {
		t.Fatalf("scrub of a %d byte log allocated %d bytes, over 2x", n, alloc)
	}
}

func BenchmarkSecretValuesScrubLargeLog(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		alloc, n := scrubLargeLogAllocs(b)
		if alloc > 2*uint64(n) {
			b.Fatalf("scrub of a %d byte log allocated %d bytes, over 2x", n, alloc)
		}
		b.SetBytes(int64(n))
		b.ReportMetric(float64(alloc)/float64(n), "alloc/input")
	}
}
