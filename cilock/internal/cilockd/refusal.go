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

package cilockd

// Stable codes, spelled as cilockd.md §4.5 spells them. The code is the
// compatibility surface; the prose in Why is not.
const (
	CodeHostRefused        = "daemon-host-refused"
	CodeOriginRefused      = "daemon-origin-refused"
	CodeContentTypeRefused = "daemon-content-type-refused"
	CodeClientVersion      = "daemon-client-version"
	CodeListenNotLoopback  = "daemon-listen-not-loopback"
)

// Actors (cilockd-ux.md §5.6): who can change the answer.
const (
	ActorAgent    = "agent"
	ActorHuman    = "human"
	ActorOperator = "operator"
)

// Refusal is the cilockd-ux.md §5.6 envelope that cilockd.md §4.5 adopts.
// Members the daemon has nothing for at this layer (commit, repository,
// principal, policy) are absent, never invented. docs is absent until the
// generated #daemon-* anchors exist (ux §5.6: "docs anchors do not exist yet").
type Refusal struct {
	Code                string            `json:"code"`
	Decision            string            `json:"decision"`
	Evaluated           bool              `json:"evaluated"`
	FailedBinding       string            `json:"failed_binding"`
	MissingEvidence     []any             `json:"missing_evidence"`
	RetryWithoutChanges bool              `json:"retry_without_changes"`
	RetryAfter          *string           `json:"retry_after"`
	Remediation         Remediation       `json:"remediation"`
	Detail              map[string]string `json:"detail,omitempty"`
	Why                 string            `json:"why"`
	Protocol            int               `json:"protocol"`
}

// Remediation.Command is non-null only for actor agent and only when the
// command produces the missing thing (ux §5.6). No refusal in this package has
// such a command yet (`cilock daemon mcp-config` does not exist), so it is
// always null and the act is named in Why.
type Remediation struct {
	Command *string `json:"command"`
	Actor   string  `json:"actor"`
}

// newRefusal builds a judged, final refusal: evaluated true, and an unchanged
// retry returns the same answer (§4.5 rows for every code above say false).
func newRefusal(code, binding, actor, why string, detail map[string]string) *Refusal {
	return &Refusal{
		Code:            code,
		Decision:        "REFUSED",
		Evaluated:       true,
		FailedBinding:   binding,
		MissingEvidence: []any{},
		Remediation:     Remediation{Actor: actor},
		Detail:          detail,
		Why:             why,
		Protocol:        ProtocolVersion,
	}
}
