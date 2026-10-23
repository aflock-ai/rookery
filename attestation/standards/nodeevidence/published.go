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

package nodeevidence

import "sort"

// publishedUnitTemplates is the set of cilock-agent@.service digests a
// verifier credits (plan D7: compiled in). It lives here, beside B4, so every
// verifier (cilock verify and the platform's attestation page) credits the
// same set. A literal, never computed from the template, so editing the
// template cannot publish itself: nodeunit's
// TestTemplateDigestIsPinnedAndPublished goes red first.
var publishedUnitTemplates = map[string]string{
	"4dae3c91a2aa51e50c16c28a66c13d56a62f3ab3d17e9a1b9fb23bca8a57c29d": "cilock-agent@.service v1, rev 3, cilockd paths (CILOCK_EXPERIMENTAL_NODE)",
}

// PublishedUnitTemplates is the compiled set, sorted, for a verifier's policy.
func PublishedUnitTemplates() []string {
	out := make([]string, 0, len(publishedUnitTemplates))
	for d := range publishedUnitTemplates {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// IsPublishedUnitTemplate reports whether digest names a published template.
func IsPublishedUnitTemplate(digest string) bool {
	_, ok := publishedUnitTemplates[digest]
	return ok
}
