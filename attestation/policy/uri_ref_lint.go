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

import "strings"

// URIGlobMissingRef reports a cert uri glob that ends a workflow file name in
// a bare '*' and has no '@' (#19843), such as
//
//	https://github.com/org/repo/.github/workflows/release.yml*
//
// Without '@' the pattern is not a ref glob (isURIRefGlob), so the trailing
// '*' matches any ref and also any workflow file whose name starts with
// "release.yml" ("release.yml-other.yml@…"). The author almost always meant
// this workflow at any ref, which is spelled "release.yml@*"; that is the
// suggestion returned.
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

const uriMissingRefWarnKey = "uri-missing-ref|"

// warnURIGlobMissingRef warns once per process, at policy load, for each
// functionary uri that URIGlobMissingRef flags. It never refuses the policy.
func warnURIGlobMissingRef(name string, step Step) {
	for i, f := range step.Functionaries {
		for _, uri := range f.CertConstraint.URIs {
			suggestion, ok := URIGlobMissingRef(uri)
			if !ok {
				continue
			}
			warnGlobOnce(uriMissingRefWarnKey+name+"|"+uri,
				"step %q functionary %d: certConstraint.uris entry %q has no '@', so its trailing '*' matches any ref and any workflow file whose name starts with the same text; for this workflow at any ref write %q (#19843)",
				name, i, uri, suggestion)
		}
	}
}
