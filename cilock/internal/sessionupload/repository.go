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

package sessionupload

import (
	"net/url"
	"regexp"
	"strings"
)

// RemoteRepository is the github.com/<owner>/<name> one git remote names, in
// the platform's canonical spelling, or "" when it names no GitHub
// repository. It is judge-api/pkg/agentsessions remoteRepository and
// CanonicalRepository, ported: the session binding, the capture read and the
// upload must name a repository exactly as the platform keys it, or a
// spelling of one repository would read as another and withhold the session.
// testdata/remote-vectors.json holds the cases; the platform's test reads the
// same file.
func RemoteRepository(remote string) string {
	remote = strings.TrimSpace(remote)
	path := urlRemotePath(remote)
	if m := scpRemote.FindStringSubmatch(remote); m != nil {
		path = m[1]
	}
	if path == "" || strings.Count(path, "/") != 1 {
		return ""
	}
	return canonicalRepository("github.com/" + path)
}

// scpRemote is git's scp-like spelling, git@github.com:<owner>/<name>.
var scpRemote = regexp.MustCompile(`^git@github\.com:([^/]+/[^/]+?)/?$`)

// urlRemotePath is the path of an https or ssh URL on github.com, with the
// scheme's default port or none and, for ssh, the git user or none; "" for
// anything else.
func urlRemotePath(remote string) string {
	u, err := url.Parse(remote)
	if err != nil || u.RawQuery != "" || u.Fragment != "" || !strings.EqualFold(u.Hostname(), "github.com") {
		return ""
	}
	_, hasPassword := u.User.Password()
	// An https remote's user information (a login, a token) names a
	// credential, not the repository: the host, port and path do.
	https := u.Scheme == "https" && (u.Port() == "" || u.Port() == "443")
	ssh := u.Scheme == "ssh" && (u.User == nil || u.User.Username() == "git") && !hasPassword && (u.Port() == "" || u.Port() == "22")
	if !https && !ssh {
		return ""
	}
	return strings.TrimSuffix(strings.TrimPrefix(u.Path, "/"), "/")
}

var repositoryRE = regexp.MustCompile(`^github\.com/[a-z0-9](?:[a-z0-9_-]{0,38})/[a-z0-9._-]{1,100}$`)

// canonicalRepository lower-cases repo and strips one ".git", or returns ""
// for anything that is then not github.com/<owner>/<name>.
func canonicalRepository(repo string) string {
	c := strings.TrimSuffix(strings.ToLower(repo), ".git")
	if !repositoryRE.MatchString(c) || strings.HasSuffix(c, ".") || strings.HasSuffix(c, ".git") {
		return ""
	}
	return c
}
