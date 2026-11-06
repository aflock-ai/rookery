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

package redact

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestURLQueryCredentials(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{
			"aws sigv4 presigned url",
			"https://b.s3.amazonaws.com/x?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20261105%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261105T000000Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=deadbeefsig",
			"https://b.s3.amazonaws.com/x?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=******&X-Amz-Date=20261105T000000Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=******",
		},
		{
			"aws session token, lower case",
			"https://b.s3.amazonaws.com/x?x-amz-security-token=FwoGZXIvYXdzEXAMPLE&x-amz-signature=abc",
			"https://b.s3.amazonaws.com/x?x-amz-security-token=******&x-amz-signature=******",
		},
		{
			"gcs v4 signed url",
			"https://storage.googleapis.com/b/o?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=sa%40p.iam.gserviceaccount.com%2F20261105&X-Goog-Signature=0a1b2c",
			"https://storage.googleapis.com/b/o?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=******&X-Goog-Signature=******",
		},
		{
			"azure sas",
			"https://acct.blob.core.windows.net/c/b?sv=2022-11-02&ss=b&srt=o&sp=r&se=2026-11-06T00:00:00Z&sig=AbC%2Bdef%3D",
			"https://acct.blob.core.windows.net/c/b?sv=2022-11-02&ss=b&srt=o&sp=r&se=2026-11-06T00:00:00Z&sig=******",
		},
		{"azure sas, sig first", "https://a.blob.core.windows.net/c?SIG=xyz&sv=2022-11-02", "https://a.blob.core.windows.net/c?SIG=******&sv=2022-11-02"},
		{"token", "https://h/x?token=t0k", "https://h/x?token=******"},
		{"access_token in a fragment", "https://h/cb?state=s1#access_token=at0k&expires_in=3600", "https://h/cb?state=s1#access_token=******&expires_in=3600"},
		{"api_key", "https://h/x?api_key=k1", "https://h/x?api_key=******"},
		{"apikey", "https://h/x?ApiKey=k1", "https://h/x?ApiKey=******"},
		{"api-key", "https://h/x?x-api-key=k1", "https://h/x?x-api-key=******"},
		{"key", "https://maps.googleapis.com/x?key=AIzaEXAMPLE&q=1", "https://maps.googleapis.com/x?key=******&q=1"},
		{"secret", "https://h/x?client_id=c&client_secret=cs1", "https://h/x?client_id=c&client_secret=******"},
		{"password", "https://h/x?PASSWORD=pw1", "https://h/x?PASSWORD=******"},
		{"signature", "https://h/x?Expires=1&Signature=s1&Key-Pair-Id=K", "https://h/x?Expires=1&Signature=******&Key-Pair-Id=K"},
		{"auth", "https://h/x?auth=a1", "https://h/x?auth=******"},
		{"private_token", "https://gitlab.example.com/api/v4/x?private_token=glpat-x", "https://gitlab.example.com/api/v4/x?private_token=******"},
		{"percent-encoded name", "https://h/x?X%2DAmz%2DSignature=s1", "https://h/x?X%2DAmz%2DSignature=******"},
		{"undecodable name is taken as a credential", "https://h/x?bad%zzname=v1", "https://h/x?bad%zzname=******"},
		{"html-escaped ampersand", "https://h/x?a=1&amp;sig=s1", "https://h/x?a=1&amp;sig=******"},
		{"no scheme", "b.s3.amazonaws.com/x?X-Amz-Signature=s1", "b.s3.amazonaws.com/x?X-Amz-Signature=******"},
		{"inside text, takes the text after it", "curl -o f https://h/x?token=t0k --retry 3", "curl -o f https://h/x?token=******"},
		{"inside text, a later param keeps its own boundary", "curl https://h/x?token=t0k&a=1 --retry 3", "curl https://h/x?token=******&a=1 --retry 3"},
		{"whitespace in an earlier param", "https://h/x?q=hello world&password=my secret", "https://h/x?q=hello world&password=******"},
		{"whitespace in text and in the password", "run https://h/x?q=a&password=my secret now", "run https://h/x?q=a&password=******"},
		{"json framing after a whole-value url is taken with it", `{"url":"https://h/x?sig=s1","n":1}`, `{"url":"https://h/x?sig=******`},
		{"json framing after a url inside text", `x {"url":"https://h/x?sig=s1","n":1} y`, `x {"url":"https://h/x?sig=******`},
		{"two urls in text", "urls: https://a/x?token=t1 https://b/y?token=t2", "urls: https://a/x?token=******"},
		{"a whole-value url runs past a space", "https://a/x?token=t1 https://b/y?token=t2", "https://a/x?token=******"},
		{"leading apostrophe", "https://h/x?password='secret", "https://h/x?password=******"},
		{"embedded apostrophe", "https://h/x?password=se'cret&a=1", "https://h/x?password=******&a=1"},
		{"embedded double quote", `https://h/x?token=a"b&a=1`, `https://h/x?token=******&a=1`},
		{"embedded angle bracket and backtick", "https://h/x?token=a<b>c`d", "https://h/x?token=******"},
		{"space in a whole-value password", "https://h/x?password=my pw", "https://h/x?password=******"},
		{"space in a quoted whole value", `"https://h/x?password=my pw"`, `"https://h/x?password=******`},
		{"leading space", "  https://h/x?password=my pw", "  https://h/x?password=******"},
		{"quote in the name", "https://h/x?'password=s1", "https://h/x?'password=******"},
		{"encoded ampersand stays inside the value", "https://h/x?password=p%26w&ok=1", "https://h/x?password=******&ok=1"},
		{"unicode-escaped ampersand stays inside the value", `https://h/x?token=t1\u0026ok=1`, `https://h/x?token=******`},
		{"empty value kept", "https://h/x?token=&a=1", "https://h/x?token=&a=1"},
		{"already redacted", "https://h/x?token=******", "https://h/x?token=******"},
		{"ordinary params kept", "https://h/x?page=2&sort=asc&monkey=1&keys=a", "https://h/x?page=2&sort=asc&monkey=1&keys=a"},
		{"key=value without a separator is not a query", "token=abc", "token=abc"},
		{"path segment is not a name", "https://h/token=abc", "https://h/token=abc"},
		{"no equals", "https://h/x?token", "https://h/x?token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := URLQueryCredentials(tc.in)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, got, URLQueryCredentials(got), "not idempotent")
		})
	}
}

// Every listed name, in every casing, after every separator, in every framing
// a value is found in: the secret never survives and the marker takes its
// place.
func TestURLQueryCredentialsNeverSignsTheValue(t *testing.T) {
	names := []string{
		"X-Amz-Signature", "X-Amz-Credential", "X-Amz-Security-Token", "X-Goog-Signature", "X-Goog-Credential",
		"sig", "token", "access_token", "api_key", "apikey", "key", "secret", "password", "signature", "auth",
		"client_secret", "refresh_token", "private_token", "x-api-key",
	}
	const secret = "s3cr3tVAL%2Bue"
	for _, name := range names {
		for _, n := range []string{name, strings.ToLower(name), strings.ToUpper(name)} {
			for _, sep := range []string{"?", "&", ";", "#"} {
				param := "https://h.example.com/p?a=1" + sep + n + "=" + secret
				for _, value := range []string{
					param,
					param + "&b=2",
					"run " + param + " now",
					`"` + param + `"`,
					`{"u":"` + param + `"}`,
					"<a href='" + param + "'>",
				} {
					got := URLQueryCredentials(value)
					assert.NotContains(t, got, "s3cr3t", "%q", value)
					assert.Contains(t, got, n+"="+Marker, "%q", value)
				}
			}
		}
	}
}

// A credential may hold any byte but a raw '&'. Whatever byte sits inside it,
// no part of it survives in a URL that is the value, quoted or not.
func TestURLQueryCredentialsKeepsNoTailAfterAnyByte(t *testing.T) {
	for b := 0; b < 128; b++ {
		if b == '&' {
			continue
		}
		secret := "s3cr3t" + string(rune(b)) + "tailq"
		for _, value := range []string{
			"https://h.example.com/p?token=" + secret,
			"https://h.example.com/p?a=1&token=" + secret + "&b=2",
			`"https://h.example.com/p?token=` + secret + `"`,
			"run https://h.example.com/p?q=a b&token=" + secret + " now",
		} {
			got := URLQueryCredentials(value)
			assert.NotContains(t, got, "s3cr3t", "byte %#x: %q", b, value)
			assert.NotContains(t, got, "tailq", "byte %#x: %q", b, value)
		}
	}
}

func TestURLQueryCredentialsInText(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"rest of the line goes, next line stays", "GET https://h/x?token=t1 200 OK\nnext\n", "GET https://h/x?token=******\nnext\n"},
		{"crlf", "a https://h/x?sig=s1 b\r\nnext", "a https://h/x?sig=******\r\nnext"},
		{"lone cr", "https://h/x?sig=s1\rnext", "https://h/x?sig=******\rnext"},
		{"a later param keeps its own boundary", "https://h/x?token=t1&a=1 rest\n", "https://h/x?token=******&a=1 rest\n"},
		{"whitespace in an earlier param", "https://h/x?q=hello world&password=my secret\nok", "https://h/x?q=hello world&password=******\nok"},
		{"one per line", "?token=a\n?token=b\n", "?token=******\n?token=******\n"},
		{"no credential", "plain=1\nx=2\n", "plain=1\nx=2\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := URLQueryCredentialsInText(tc.in)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, got, URLQueryCredentialsInText(got), "not idempotent")
		})
	}
}
