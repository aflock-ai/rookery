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

package nix

import (
	"regexp"
	"strings"
)

const (
	redactedUserinfo = "userinfo removed"
	redactedQuery    = "query dropped"
)

var urlScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// redactURL removes what a URL can carry as a secret. The user name and
// password before the "@" of the authority go, and so does the whole query
// string and fragment: a query is where tokens and keys are put ("?token=",
// "?ssh-key=", "?secret-key=") and no list of the names that matter is safe to
// rely on. It returns the cleaned URL and which parts were removed. A value
// that is not a URL (auto, daemon, a path) comes back unchanged.
func redactURL(s string) (string, []string) {
	var removed []string
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
		removed = append(removed, redactedQuery)
	}
	if m := urlScheme.FindString(s); m != "" {
		rest := s[len(m):]
		auth, path := rest, ""
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			auth, path = rest[:j], rest[j:]
		}
		if k := strings.LastIndexByte(auth, '@'); k >= 0 {
			auth = auth[k+1:]
			removed = append(removed, redactedUserinfo)
		}
		s = m + auth + path
	}
	return s, removed
}

// redactURLList cleans each whitespace-separated entry of a setting's value and
// returns the parts removed anywhere in it, each once.
func redactURLList(val string) (string, []string) {
	fields := strings.Fields(val)
	seen := map[string]bool{}
	var removed []string
	for i, f := range fields {
		clean, r := redactURL(f)
		fields[i] = clean
		for _, w := range r {
			if !seen[w] {
				seen[w] = true
				removed = append(removed, w)
			}
		}
	}
	return strings.Join(fields, " "), removed
}

// schemeOf is the scheme of a store or URL value, "" when it has none. A host
// name is never part of it.
func schemeOf(s string) string {
	if i := strings.Index(s, "://"); i > 0 {
		return s[:i]
	}
	if i := strings.IndexAny(s, "?"); i > 0 {
		return s[:i]
	}
	return s
}
