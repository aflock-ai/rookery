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

package policy

import (
	"fmt"
	"strings"
)

// URIGlobMissingRef reports a cert uri glob that ends a workflow file name in
// a bare '*' and has no '@' (#19843), such as
//
//	https://github.com/org/repo/.github/workflows/release.yml*
//
// Without '@' the pattern is not a ref glob (isURIRefGlob), so the trailing
// '*' matches any ref and also any workflow file whose name starts with
// "release.yml" ("release.yml-other.yml@…"). The suggestion returned is
// "…/release.yml@*": in a ref glob '*' crosses '/' but not '@', so it admits
// this workflow at any ref without an '@' and refuses a ref that has one
// (fails closed). "@**" is never suggested: it crosses '@', so it also admits
// a different workflow file whose name continues past an '@'
// ("release.yml@audit.yml@refs/heads/main"). A glob matches the part before
// the first '@' ignoring case, so "@*" also admits "Release.yml"; an exact pin does not.
// URIGlobMissingRefAdvice names an explicit ref first and says both.
//
// It flags only a '*' that directly follows a ".yml" or ".yaml" file name.
// A directory glob ("…/repo/*") or a SPIFFE ID ("…/agent/*") has no ref to
// forget and stays silent. This is a lint: matching is unchanged.
func URIGlobMissingRef(pattern string) (suggestion string, ok bool) {
	if strings.ContainsRune(pattern, '@') {
		return "", false
	}
	base := strings.TrimRight(pattern, "*")
	if base == pattern {
		return "", false
	}
	lower := strings.ToLower(base)
	if !strings.HasSuffix(lower, ".yml") && !strings.HasSuffix(lower, ".yaml") {
		return "", false
	}
	return base + "@*", true
}

// URIGlobMissingRefAdvice is the warning text after the owner and index, for
// a uri and the suggestion URIGlobMissingRef returned for it. Both the load
// warning and `cilock policy validate` print it, so the two cannot drift.
func URIGlobMissingRefAdvice(uri, suggestion string) string {
	workflow := strings.TrimSuffix(suggestion, "@*")
	return fmt.Sprintf("certConstraint.uris entry %q has no '@', so its trailing '*' matches any ref and any workflow file whose name starts with the same text; "+
		"pin the ref that should sign, for example %q, or write %q to allow any ref that contains no '@' "+
		"(not \"@**\": it also matches a different workflow file whose name contains '@'); "+
		"a glob matches the part before '@' ignoring case, so \"@*\" also admits a workflow file whose name differs only in case; the exact ref does not",
		uri, workflow+"@refs/heads/main", suggestion)
}

const uriMissingRefWarnKey = "uri-missing-ref|"

// warnURIGlobMissingRef warns once per process, at policy load, for each
// functionary uri that URIGlobMissingRef flags. owner names where the
// functionaries sit in the policy, by the policy's own names: `step "build"`
// or `external attestation "release-gate"`. It never refuses the policy.
func warnURIGlobMissingRef(owner string, functionaries []Functionary) {
	for i, f := range functionaries {
		for _, uri := range f.CertConstraint.URIs {
			suggestion, ok := URIGlobMissingRef(uri)
			if !ok {
				continue
			}
			warnGlobOnce(uriMissingRefWarnKey+owner+"|"+uri,
				"%s functionary %d: %s. This is a warning: the policy still verifies as written",
				owner, i, URIGlobMissingRefAdvice(uri, suggestion))
		}
	}
}
