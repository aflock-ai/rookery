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

import "strings"

// URLCredentialsInMavenArg is URLCredentialsInArg for an argv element that
// Maven itself reads as a goal or phase: a positional argument of an mvn,
// mvnw or mvnd invocation. The caller decides that from the argv; this
// function only checks the element's shape. An element that is wholly a
// Maven goal (IsMavenGoal) is kept; every other element is redacted as
// URLCredentialsInArg redacts it.
//
// Nothing else reads its argv this way, so the exception stays out of every
// other sink: an environment value, a line of output, a traced cmdline, and
// an argv element of any other program keep the scheme-less rule, under which
// "alice:hunter2@proxy" is a credential.
func URLCredentialsInMavenArg(arg string) string {
	if IsMavenGoal(arg) {
		return arg
	}
	return URLCredentialsInArg(arg)
}

// IsMavenGoal reports whether s is wholly a Maven goal with an execution id,
// plugin:goal@executionId, in any coordinate form mvn reads: "prefix:goal",
// "groupId:artifactId:goal" or "groupId:artifactId:version:goal" (#13610).
// Adobe's "codex:getLatestBuild@secretStoreBuild" was signed as
// "******@secretStoreBuild", which hides the goal a reviewer and a policy read.
//
// The shape is held tight, so a credential that differs from a goal by a byte
// a goal never carries is redacted even in Maven's argv:
//
//   - the execution id is one DNS label of [A-Za-z0-9_-] with a letter in it:
//     no '.', no port, no path, not an IP literal or a number, not localhost;
//   - the coordinates are two to four segments of [A-Za-z0-9._-], none empty,
//     so a password holding any other byte ('!', '%', '+', '/', '=', ...) is
//     redacted;
//   - no segment is token-shaped (isTokenShaped).
func IsMavenGoal(s string) bool {
	at := strings.LastIndexByte(s, '@')
	if at < 0 {
		return false
	}
	coordinates, id := s[:at], s[at+1:]
	if !isExecutionID(id) || strings.EqualFold(id, "localhost") {
		return false
	}
	segments := strings.Split(coordinates, ":")
	if len(segments) < 2 || len(segments) > 4 {
		return false
	}
	for _, seg := range segments {
		if seg == "" || !allBytes(seg, isCoordinateByte) || isTokenShaped(seg) {
			return false
		}
	}
	return true
}

// isExecutionID reports whether s is one bare DNS label with a letter in it.
func isExecutionID(s string) bool {
	if s == "" || !allBytes(s, func(b byte) bool { return isAlphaNum(b) || b == '-' || b == '_' }) {
		return false
	}
	return strings.ContainsFunc(s, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' })
}

func isCoordinateByte(b byte) bool {
	return isAlphaNum(b) || b == '.' || b == '-' || b == '_'
}

// tokenPrefixes open the tokens of GitHub, GitLab, Slack, npm and AWS.
var tokenPrefixes = []string{
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "gldt-",
	"xoxa-", "xoxb-", "xoxp-", "xoxr-", "xoxs-", "npm_", "AKIA", "ASIA",
}

// isTokenShaped reports whether a coordinate segment reads as a token: a
// known token prefix, or 20 or more bytes holding both a letter and a digit
// (a hex or base62 secret). Maven names that long are words without digits
// ("maven-deploy-plugin", "org.apache.maven.plugins"), and a version is short.
func isTokenShaped(s string) bool {
	for _, p := range tokenPrefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return len(s) >= 20 &&
		strings.ContainsFunc(s, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }) &&
		strings.ContainsFunc(s, func(r rune) bool { return r >= '0' && r <= '9' })
}
