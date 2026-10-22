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

import (
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/invopop/jsonschema"
)

// BoundaryV5PredicateType is the receipt of a launchd-seatbelt launch on a
// Mac node (docs/design/planned/launch-boundary-v5-darwin.md). Linux nodes
// sign BoundaryPredicateType (v4); the verifier picks the path by the
// verified statement's type, never by a field inside it. Subjects are
// SubjectSessionKey and SubjectNodeKey, as on v4.
const BoundaryV5PredicateType = "https://aflock.ai/attestations/launch-boundary/v5"

// DescendantsES is v5's one coverage.descendants: the ES observer's
// descendants client scoped the run (macos-es-observer.md section 5).
const DescendantsES = "es-descendants"

// LaunchBoundaryV5 is launch-boundary/v5. Launch, Agent, Session, Readback
// and Egress are v4's types and mean what they mean there.
type LaunchBoundaryV5 struct {
	Launch   Launch          `json:"launch"`
	Host     HostDarwin      `json:"host"`
	Profile  ProfileSeatbelt `json:"profile"`
	Agent    Agent           `json:"agent"`
	Session  Session         `json:"session"`
	Readback []Fact          `json:"readback"`
	Sandbox  Sandbox         `json:"sandbox"`
	Egress   Egress          `json:"egress"`
	Coverage CoverageV5      `json:"coverage"`
}

// HostDarwin names the Mac: sw_vers -productVersion, uname -r, and launchd's
// version string.
type HostDarwin struct {
	OS        string `json:"os" jsonschema:"enum=darwin"`
	OSVersion string `json:"os_version" jsonschema:"pattern=^[0-9]+\\.[0-9]+(\\.[0-9]+)?$"`
	Kernel    string `json:"kernel" jsonschema:"minLength=1"`
	Launchd   string `json:"launchd" jsonschema:"minLength=1"`
}

// ProfileSeatbelt is the box a Mac node started: a per-agent LaunchDaemon
// that is the published plist template with exactly two substitutions,
// Label and User, both carried here so B4 recomputes it from published
// bytes, and the published Seatbelt profile the shim applied.
// BoundarySHA256 is BoundaryDigestV5 of this object.
type ProfileSeatbelt struct {
	Kind                string `json:"kind" jsonschema:"enum=launchd-seatbelt"`
	Label               string `json:"label" jsonschema:"pattern=^com\\.testifysec\\.cilock-agent\\.[a-z_][a-z0-9_-]*$"`
	User                string `json:"user" jsonschema:"pattern=^[a-z_][a-z0-9_-]*$"`
	PlistTemplateSHA256 string `json:"plist_template_sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	SeatbeltSHA256      string `json:"seatbelt_sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
	BoundarySHA256      string `json:"boundary_sha256" jsonschema:"pattern=^[0-9a-f]{64}$"`
}

// Sandbox is what the node read back of the agent's Seatbelt sandbox with
// sandbox_check (B4m's darwin form). When status is not observed nothing was
// read: network_ip is "unknown" and denied_paths is []. A row the node could
// not read is never written as denied.
type Sandbox struct {
	Status      string          `json:"status" jsonschema:"enum=observed,enum=unavailable,enum=failed"`
	Source      string          `json:"source" jsonschema:"enum=node:sandbox_check,enum=shim:sandbox_check"`
	NetworkIP   string          `json:"network_ip" jsonschema:"enum=denied,enum=allowed,enum=unknown"`
	DeniedPaths []SandboxDenied `json:"denied_paths" jsonschema:"maxItems=64"`
}

// SandboxDenied is one required denied path and what sandbox_check said.
type SandboxDenied struct {
	Path   string `json:"path" jsonschema:"pattern=^/"`
	Status string `json:"status" jsonschema:"enum=denied,enum=allowed,enum=unknown"`
}

// CoverageV5 is v4's coverage with the descendants an ES client scoped.
type CoverageV5 struct {
	LaterImages        string `json:"later_images" jsonschema:"enum=not-covered"`
	SameUIDOutsideUnit string `json:"same_uid_outside_unit" jsonschema:"enum=none-at-launch,enum=present,enum=unknown"`
	Descendants        string `json:"descendants" jsonschema:"enum=es-descendants"`
}

// darwinDockerSock is Docker Desktop's socket path on a Mac.
const darwinDockerSock = "/var/run/docker.sock"

// EgressModeNone is the one egress mode a v5 receipt is credited with.
const EgressModeNone = "none"

// RequiredDarwinDeniedPaths is the Mac profile's denied set, the verifier's
// as on Linux (RequiredDeniedPaths): a path the receipt omits still fails.
// Provisional until M2 and M8 run (launch-boundary-v5-darwin.md section 7).
var RequiredDarwinDeniedPaths = []string{
	darwinDockerSock,
	"/Library/Keychains/System.keychain",
}

// BoundaryV5Schema is the JSON Schema of launch-boundary/v5.
func BoundaryV5Schema() *jsonschema.Schema { return jsonschema.Reflect(&LaunchBoundaryV5{}) }

// JSONSchemaExtend makes Sandbox conditional on status, like Mounts.
func (Sandbox) JSONSchemaExtend(s *jsonschema.Schema) {
	none := uint64(0)
	s.If = obj(member{statusMember, &jsonschema.Schema{Const: StatusObserved}})
	s.If.Required = []string{statusMember}
	s.Else = obj(member{"network_ip", &jsonschema.Schema{Const: "unknown"}},
		member{"denied_paths", &jsonschema.Schema{MaxItems: &none}})
}

// BoundaryDigestV5 is profile.boundary_sha256 of a v5 receipt: SHA-256 of
// the RFC 8785 encoding of the profile without its boundary_sha256 member,
// the rule BoundaryDigest applies to v4. The producer and B4 both call it.
func BoundaryDigestV5(p ProfileSeatbelt) (string, error) {
	for _, s := range []string{p.Kind, p.Label, p.User, p.PlistTemplateSHA256, p.SeatbeltSHA256} {
		if !utf8.ValidString(s) {
			return "", errors.New("boundary digest: profile string is not valid UTF-8")
		}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", err
	}
	delete(m, "boundary_sha256")
	return jcsDigest(m)
}
