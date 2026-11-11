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
)

// mavenGoals are the goal arguments Maven reads as plugin:goal@executionId,
// in every coordinate form mvn accepts: prefix, groupId:artifactId, and
// groupId:artifactId:version. The first two are from Adobe's Jenkins build
// (#13610), signed as "******@secretStoreBuild" and "******@tag".
var mavenGoals = []string{
	"codex:getLatestBuild@secretStoreBuild",
	"docker:tag@tag",
	"io.fabric8:docker-maven-plugin:push@push_image",
	"org.apache.maven.plugins:maven-deploy-plugin:3.1.1:deploy@release-repo",
	"exec:java@generate-sources",
}

// IsMavenGoal holds for every goal form, and Maven's argv keeps the goal.
func TestMavenGoalIsKeptInMavenArgv(t *testing.T) {
	for _, goal := range mavenGoals {
		if !IsMavenGoal(goal) {
			t.Errorf("IsMavenGoal(%q) = false", goal)
		}
		if got := URLCredentialsInMavenArg(goal); got != goal {
			t.Errorf("Maven goal %q is signed as %q", goal, got)
		}
	}
}

// Every other sink keeps the scheme-less rule: the same bytes are a proxy
// credential in an environment value, in another program's argv and in text,
// so "alice:hunter2@proxy" and a goal-shaped string are both still redacted.
func TestMavenGoalShapeIsStillACredentialOutsideMavenArgv(t *testing.T) {
	sinks := map[string]func(string) string{
		"environment value": URLCredentials,
		"argv element":      URLCredentialsInArg,
		"text":              func(v string) string { return URLCredentialsInText("curl -x " + v + " https://example.com") },
	}
	for _, value := range append([]string{"alice:hunter2@proxy"}, mavenGoals...) {
		userinfo := value[:strings.LastIndexByte(value, '@')]
		for name, redact := range sinks {
			if got := redact(value); strings.Contains(got, userinfo) {
				t.Errorf("%s: %q is signed as %q", name, value, got)
			}
		}
	}
}

// Every credential that differs from a goal by a byte a goal never has is
// still redacted in Maven's own argv: a scheme, "//", a port, a dotted or
// numeric host, localhost, a byte outside Maven coordinates, a token prefix,
// a token-shaped or hex segment, or more coordinate segments than Maven reads.
func TestCredentialsNearAMavenGoalAreStillRedactedInMavenArgv(t *testing.T) {
	cases := map[string]string{
		"https URL":            "https://user:pass@host",
		"goal with a scheme":   "http://codex:getLatestBuild@secretStoreBuild",
		"network path":         "//codex:getLatestBuild@secretStoreBuild",
		"port":                 "codex:getLatestBuild@secretStoreBuild:8080",
		"empty port":           "codex:getLatestBuild@secretStoreBuild:",
		"dotted host":          "alice:hunter2@proxy.corp.example",
		"IPv4 host":            "alice:hunter2@10.0.0.1",
		"numeric host":         "alice:hunter2@2130706433",
		"localhost":            "alice:hunter2@localhost",
		"LOCALHOST":            "alice:hunter2@LOCALHOST",
		"special byte":         "alice:hunt3r!@proxy",
		"percent-encoded":      "alice:p%40ss@proxy",
		"GitHub token":         "x:ghp_0123456789abcdefABCDEF0123456789abcd@proxy",
		"GitHub app token":     "ghs_0123456789abcdefABCDEF0123456789abcd:x-oauth-basic@github",
		"GitLab token":         "oauth2:glpat-0123456789abcdefABCD@gitlab",
		"AWS key id":           "AKIAIOSFODNN7EXAMPLE:secret@proxy",
		"token-shaped segment": "ci:Xk9aQ7mZ2pL8vB3nR6tY1wE4@proxy",
		"hex token":            "ci:0123456789abcdef0123456789abcdef01234567@proxy",
		"five segments":        "a:b:c:d:e@proxy",
		"empty user":           ":hunter2@proxy",
		"empty password":       "alice:@proxy",
		"key and value":        "HTTPS_PROXY=alice:hunter2@proxy:3128",
		"flag value":           "--proxy=alice:hunter2@proxy.corp.example",
		"path after host":      "codex:getLatestBuild@secretStoreBuild/x",
		"token at a port":      "ghp_0123456789abcdefABCDEF0123456789abcd@proxy:3128",
	}
	for name, value := range cases {
		user := value
		if i := strings.Index(user, "://"); i >= 0 {
			user = user[i+3:]
		}
		user = strings.TrimLeft(user, "/")
		if k := strings.IndexByte(user, '='); k >= 0 && k < strings.IndexByte(user, '@') {
			user = user[k+1:]
		}
		userinfo := user[:strings.LastIndexByte(user, '@')]
		if IsMavenGoal(value) {
			t.Errorf("%s: IsMavenGoal(%q) = true", name, value)
		}
		if got := URLCredentialsInMavenArg(value); got == value || userinfo != "" && strings.Contains(got, userinfo) {
			t.Errorf("%s: %q in Maven's argv is signed as %q", name, value, got)
		}
	}
}
