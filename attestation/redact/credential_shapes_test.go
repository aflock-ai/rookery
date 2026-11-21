// jade:ring local
//
// Copyright 2026 TestifySec, Inc.

package redact

import (
	"strings"
	"testing"
)

func TestCredentialShapes(t *testing.T) {
	for in, want := range map[string]string{
		"Authorization: Basic dXNlcjpwYXNzd29yZA==\n":           "Authorization: Basic ******\n",
		"authorization=Bearer abc.def-ghi_jkl":                  "authorization=Bearer ******",
		`{"Authorization": "Token abcdefgh12345678"}`:           `{"Authorization": "Token ******"}`,
		"see the Authorization header docs for details ok":      "see the Authorization header docs for details ok",
		"Authorization: required for this endpoint here":        "Authorization: required for this endpoint here",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig_nature-1 end": "****** end",
	} {
		if got := CredentialShapes(in); got != want {
			t.Errorf("CredentialShapes(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestSecretKeyedWords(t *testing.T) {
	isSecret := func(k string) bool {
		k = strings.ToLower(k)
		return strings.Contains(k, "password") || strings.Contains(k, "token")
	}
	for in, want := range map[string]string{
		"-Xmx2g -Dproxy.password=abc -Dok=1":   "-Xmx2g -Dproxy.password=****** -Dok=1",
		`"-Dsonar.token=xyz"`:                  `"-Dsonar.token=******"`,
		"--password hunter2 --offline":         "--password ****** --offline",
		"--password --offline":                 "--password --offline",
		"-Dflag.token=true plain words":        "-Dflag.token=true plain words",
		"  leading\tand  inner   spacing kept": "  leading\tand  inner   spacing kept",
		`-Dgpg.password="two words" -Dok=1`:    `-Dgpg.password=****** -Dok=1`,
		`-Dgpg.password="one\" two" -Dok=1`:    `-Dgpg.password=****** -Dok=1`,
		`"--password" "two words" --offline`:   `"--password" ****** --offline`,
		`"-Dsonar.token=a b" --offline`:        `"-Dsonar.token=******" --offline`,
	} {
		if got := SecretKeyedWords(in, isSecret); got != want {
			t.Errorf("SecretKeyedWords(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

// BenchmarkCredentialShapes is adversarial for a backtracking engine: long
// runs of the patterns' building blocks with no terminator. Run it with
// -benchtime=1x; a wall-clock assertion in a unit test fails on a loaded host.
func BenchmarkCredentialShapes(b *testing.B) {
	in := strings.Repeat("authorization: ", 50000) + strings.Repeat("eyJaaaa.eyJbbbb", 50000) + strings.Repeat("Authorization:   ", 50000)
	for i := 0; i < b.N; i++ {
		CredentialShapes(in)
	}
}

// A long run of escaped quotes must not make the word scan quadratic: it is a
// correctness input here (the secret after it is still masked).
func TestSecretKeyedWordsEscapedQuotesStayLinear(t *testing.T) {
	isSecret := func(k string) bool { return strings.Contains(strings.ToLower(k), "password") }
	in := strings.Repeat(`\"`, 200000) + ` -Dx.password=hunter2`
	if got := SecretKeyedWords(in, isSecret); strings.Contains(got, "hunter2") {
		t.Error("the secret after a run of escaped quotes survives")
	}
	in2 := strings.Repeat(`' `, 200000) + `-Dx.password=hunter2`
	if got := SecretKeyedWords(in2, isSecret); strings.Contains(got, "hunter2") {
		t.Error("the secret after unterminated quotes survives")
	}
}
