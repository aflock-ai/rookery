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
	"net/url"
	"strings"
)

// URLQueryCredentials replaces with Marker the value of every URL query
// parameter whose name says it carries a credential, keeping the name, the
// other parameters and the rest of the value.
//
// A presigned URL holds its secret in the query, not the userinfo:
// "https://b.s3.amazonaws.com/x?X-Amz-Credential=...&X-Amz-Signature=..."
// is a bearer credential for as long as it lives, and URLCredentials keeps it
// whole because it has no at-sign. The names are those of AWS SigV4 and
// SigV2, GCS V4, an Azure SAS (sig; a SAS is "sv" plus "sig", and only "sig"
// is secret) and the generic ones (token, api_key, password, ...); see
// isCredentialParam.
//
// The value is not parsed, so there is no parse failure to fail open on. A
// parameter is found wherever "name=" follows '?', '&', ';' or '#' (OAuth's
// implicit flow puts access_token in the fragment, and "&amp;" in HTML
// leaves the name after a ';'), so a URL inside longer text is covered as
// well as one that is the whole value, with or without a scheme.
//
// Its value runs to the next raw '&', which every parser reads as the next
// parameter, and to nothing else. No quote, backtick or angle bracket ends
// it: each is a byte a WHATWG parser or curl sends inside a query, so
// "?password='secret" or "?token=a\"b" is all credential. Whitespace does
// not end it either. A URL that IS the value is read whole, as URLCredentials
// reads it, so "?password=my pw" is all credential, and whitespace cannot
// tell a URL inside text from a whole one with a space earlier in its query
// ("?q=hello world&password=my secret"). So text after a credential in a
// command line or a JSON document is redacted with it. An encoded separator
// ("%26", JSON's "\u0026") does not end a value. Every ambiguity costs
// bytes of text that is not a credential, never bytes of the credential. A
// name that does not percent-decode is taken as a credential.
func URLQueryCredentials(value string) string {
	if !strings.Contains(value, "=") {
		return value
	}
	var out strings.Builder
	written := 0
	for i := 0; i < len(value); i++ {
		if !isQuerySeparator(value[i]) {
			continue
		}
		valStart, valEnd, ok := credentialValueAfter(value, i)
		if !ok {
			continue
		}
		out.WriteString(value[written:valStart])
		out.WriteString(Marker)
		written = valEnd
		i = valEnd - 1
	}
	if written == 0 {
		return value
	}
	out.WriteString(value[written:])
	return out.String()
}

// credentialValueAfter reads the parameter after the separator at sep and,
// when its name is a credential's and its value is not empty, returns where
// the value starts and ends (see URLQueryCredentials for where that is).
func credentialValueAfter(value string, sep int) (start, end int, ok bool) {
	nameStart := sep + 1
	nameEnd := nameStart
	for nameEnd < len(value) && isQueryNameByte(value[nameEnd]) {
		nameEnd++
	}
	if nameEnd == nameStart || nameEnd >= len(value) || value[nameEnd] != '=' {
		return 0, 0, false
	}
	if !isCredentialParam(value[nameStart:nameEnd]) {
		return 0, 0, false
	}
	start = nameEnd + 1
	end = len(value)
	if amp := strings.IndexByte(value[start:], '&'); amp >= 0 {
		end = start + amp
	}
	return start, end, end > start // an empty value carries no secret
}

func isQuerySeparator(b byte) bool {
	return b == '?' || b == '&' || b == ';' || b == '#'
}

// isQueryNameByte reports whether b can be part of a parameter name: any
// byte that does not end one or start the next. A quote is a name byte, so
// "?'password=..." is still found by its suffix.
func isQueryNameByte(b byte) bool {
	return b != '=' && b != '/' && !isQuerySeparator(b) && !isURLSpace(b)
}

// credentialParams are the names, lower-cased with '-' and '_' taken out,
// whose value is a credential.
var credentialParams = map[string]struct{}{
	// AWS SigV4 (X-Amz-*) and SigV2 (Signature, AWSAccessKeyId's partner).
	"xamzsignature": {}, "xamzcredential": {}, "xamzsecuritytoken": {},
	// GCS V4 signed URLs.
	"xgoogsignature": {}, "xgoogcredential": {}, "xgoogsecuritytoken": {},
	// Azure SAS.
	"sig": {},
	// Generic.
	"token": {}, "accesstoken": {}, "apikey": {}, "key": {}, "secret": {},
	"password": {}, "passwd": {}, "pwd": {}, "signature": {}, "auth": {},
	"authorization": {}, "credential": {}, "credentials": {}, "jsessionid": {},
}

// credentialParamSuffixes catch the names the list does not spell out:
// client_secret, refresh_token, private_token (GitLab), x-api-key,
// db_password, upload_signature.
var credentialParamSuffixes = []string{"token", "secret", "password", "signature", "apikey", "credential", "sessionid"}

// isCredentialParam reports whether a query parameter named name (as written,
// still percent-encoded) carries a credential. Case is ignored, and so are
// '-' and '_', so "API-Key", "api_key" and "apikey" are one name.
func isCredentialParam(name string) bool {
	decoded, err := url.QueryUnescape(name)
	if err != nil {
		return true
	}
	norm := strings.Map(func(r rune) rune {
		if r == '-' || r == '_' {
			return -1
		}
		return r
	}, strings.ToLower(decoded))
	if _, ok := credentialParams[norm]; ok {
		return true
	}
	for _, suffix := range credentialParamSuffixes {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}

// URLQueryCredentialsInText applies URLQueryCredentials to free text, such as
// a command's stdout or stderr, one line at a time. A credential's value then
// runs to the next raw '&' or the end of its line, so the rest of that line
// goes with it and the next line is kept. Read whole, one presigned URL in a
// build log would take every byte after it up to the next '&', and no URL is
// printed across a line break. Whitespace inside a line does not end a value,
// for the reason URLQueryCredentials gives; this is a stricter boundary than
// URLCredentialsInText's, which ends a URL at any whitespace.
func URLQueryCredentialsInText(text string) string {
	if !strings.Contains(text, "=") {
		return text
	}
	var out strings.Builder
	out.Grow(len(text))
	for len(text) > 0 {
		end := strings.IndexAny(text, "\n\r")
		if end < 0 {
			end = len(text)
		}
		out.WriteString(URLQueryCredentials(text[:end]))
		if end < len(text) {
			out.WriteByte(text[end]) // the line break itself is never redacted
			end++
		}
		text = text[end:]
	}
	return out.String()
}
