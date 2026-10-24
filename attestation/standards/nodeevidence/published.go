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

// publishedPlistTemplates is the darwin twin of publishedUnitTemplates: the
// box LaunchDaemon template digests (cilock nodeunit.BoxPlistTemplate,
// placeholders unexpanded) a verifier credits in B4 for a launch-boundary/v5
// receipt. A literal for the same reason; nodeunit's
// TestBoxPlistTemplateDigestIsPinnedAndPublished goes red first. Publishing
// it credits no Mac alone: B3 needs a Mac-attested registration under an
// accepted App ID, and B4m a sandbox the node observed.
var publishedPlistTemplates = map[string]string{
	"9d3d29897f21ca19fa3b0ceaa96545d2bfd05fef38857f6791e29474627bb1f4": "com.testifysec.cilock-agent.<user> v1, observer then shim, start socket 0600 (CILOCK_EXPERIMENTAL_NODE)",
}

// PublishedPlistTemplates is the compiled darwin set, sorted, for a
// verifier's policy.
func PublishedPlistTemplates() []string {
	out := make([]string, 0, len(publishedPlistTemplates))
	for d := range publishedPlistTemplates {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// IsPublishedPlistTemplate reports whether digest names a published box
// plist template.
func IsPublishedPlistTemplate(digest string) bool {
	_, ok := publishedPlistTemplates[digest]
	return ok
}

// publishedSeatbeltProfiles is the Seatbelt profile digests (cilock
// nodeunit.SeatbeltProfile) a verifier credits in B4 for a launch-boundary/v5
// receipt. A literal; nodeunit's TestSeatbeltProfileDigestIsPinnedAndPublished
// goes red first. The rules are what M8's profile leg measured
// (cilockd-node-everywhere.md section 8.1).
var publishedSeatbeltProfiles = map[string]string{
	"934040407e18a86f9722124775ae5347e6a8ffb6f1fb3dbdd947faff79294572": "cilock agent box v1: no IP, sign.sock only, docker.sock and System.keychain denied (CILOCK_EXPERIMENTAL_NODE)",
}

// PublishedSeatbeltProfiles is the compiled set, sorted, for a verifier's
// policy.
func PublishedSeatbeltProfiles() []string {
	out := make([]string, 0, len(publishedSeatbeltProfiles))
	for d := range publishedSeatbeltProfiles {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// IsPublishedSeatbeltProfile reports whether digest names a published
// Seatbelt profile.
func IsPublishedSeatbeltProfile(digest string) bool {
	_, ok := publishedSeatbeltProfiles[digest]
	return ok
}
