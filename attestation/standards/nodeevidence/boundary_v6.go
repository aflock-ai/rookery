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
	"bytes"
	"encoding/json"
	"reflect"

	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/invopop/jsonschema"
)

// BoundaryV6PredicateType is a Linux launch receipt whose mount table can
// prove the profile's fresh /run tmpfs (F1d, docs/design/planned/
// alps2-f1d-fresh-run.md). It is v4 plus each agent row's fstype and every
// host dev; v5 is the darwin receipt, so one type never carries two shapes.
const BoundaryV6PredicateType = "https://aflock.ai/attestations/launch-boundary/v6"

// MaxHostDevs bounds MountsV6.HostDevs. A host table past it is failed, never
// truncated: a dev left out would make a host tmpfs look fresh.
const MaxHostDevs = 4096

// LaunchBoundaryV6 is launch-boundary/v6: LaunchBoundary with MountsV6.
type LaunchBoundaryV6 struct {
	Launch   Launch       `json:"launch"`
	Host     Host         `json:"host"`
	Profile  Profile      `json:"profile"`
	Agent    Agent        `json:"agent"`
	Session  Session      `json:"session"`
	Readback []Fact       `json:"readback"`
	Denied   []DeniedPath `json:"denied"`
	Mounts   MountsV6     `json:"mounts"`
	Egress   Egress       `json:"egress"`
	Coverage Coverage     `json:"coverage"`
}

// MountsV6 is Mounts with AgentMountV6 rows and HostDevs: every distinct
// major:minor in the host mountinfo the node read, sorted. The node reads the
// host table before and after the agent's and lists the union, so a host
// mount removed between the reads is still listed. Empty when the status is
// not observed, like the other tables.
type MountsV6 struct {
	Status      string         `json:"status" jsonschema:"enum=observed,enum=unavailable,enum=failed"`
	Source      string         `json:"source" jsonschema:"enum=node:/proc/mountinfo,enum=shim:/proc/self/mountinfo"`
	PID         int            `json:"pid" jsonschema:"minimum=1"`
	AgentSHA256 string         `json:"agent_sha256"`
	HostSHA256  string         `json:"host_sha256"`
	Agent       []AgentMountV6 `json:"agent" jsonschema:"maxItems=1024"`
	HostCover   []HostMount    `json:"host_cover" jsonschema:"maxItems=1024"`
	DeniedReal  []DeniedReal   `json:"denied_real"`
	HostDevs    []string       `json:"host_devs" jsonschema:"maxItems=4096,uniqueItems=true"`
}

// AgentMountV6 is AgentMount plus FSType, mountinfo's field after " - ".
type AgentMountV6 struct {
	ID     int    `json:"id" jsonschema:"minimum=1"`
	Parent int    `json:"parent" jsonschema:"minimum=0"`
	Dev    string `json:"dev" jsonschema:"pattern=^[0-9]+:[0-9]+$"`
	Root   string `json:"root" jsonschema:"pattern=^(/.*|[a-z]+:\\[[0-9]+\\])$"`
	Point  string `json:"point" jsonschema:"pattern=^/"`
	FSType string `json:"fstype" jsonschema:"minLength=1"`
}

// JSONSchemaExtend: as Mounts, plus an observed table lists at least one host
// dev and an unread one lists none.
func (MountsV6) JSONSchemaExtend(s *jsonschema.Schema) {
	Mounts{}.JSONSchemaExtend(s)
	one, none := uint64(1), uint64(0)
	s.Then.Properties.Set("host_devs", &jsonschema.Schema{MinItems: &one})
	s.Else.Properties.Set("host_devs", &jsonschema.Schema{MaxItems: &none})
}

// BoundaryV6Schema is the JSON Schema of launch-boundary/v6.
func BoundaryV6Schema() *jsonschema.Schema { return jsonschema.Reflect(&LaunchBoundaryV6{}) }

// freshProof is what a v6 table adds for F1d; nil on a v4 receipt.
type freshProof struct {
	fstype   map[int]string
	hostDevs map[string]bool
}

// openV6 reads a v6 statement exactly, as openDarwin reads v5.
func openV6(payload, predicate []byte) (LaunchBoundary, error) {
	if err := requireAll(payload, reflect.TypeOf(intoto.Statement{}), "statement"); err != nil {
		return LaunchBoundary{}, err
	}
	if err := requireAll(predicate, reflect.TypeOf(LaunchBoundaryV6{}), "predicate"); err != nil {
		return LaunchBoundary{}, err
	}
	d := json.NewDecoder(bytes.NewReader(predicate))
	d.DisallowUnknownFields()
	var v6 LaunchBoundaryV6
	if err := d.Decode(&v6); err != nil {
		return LaunchBoundary{}, err
	}
	return v6.shared(), nil
}

// shared is the v4 view the Linux checks read, with the fresh proof attached.
func (lb LaunchBoundaryV6) shared() LaunchBoundary {
	m := lb.Mounts
	out := Mounts{Status: m.Status, Source: m.Source, PID: m.PID, AgentSHA256: m.AgentSHA256, HostSHA256: m.HostSHA256,
		Agent: make([]AgentMount, 0, len(m.Agent)), HostCover: m.HostCover, DeniedReal: m.DeniedReal,
		fresh: &freshProof{fstype: map[int]string{}, hostDevs: map[string]bool{}}}
	for _, a := range m.Agent {
		out.Agent = append(out.Agent, AgentMount{ID: a.ID, Parent: a.Parent, Dev: a.Dev, Root: a.Root, Point: a.Point})
		out.fresh.fstype[a.ID] = a.FSType
	}
	for _, d := range m.HostDevs {
		out.fresh.hostDevs[d] = true
	}
	if len(m.HostDevs) > MaxHostDevs || len(out.fresh.hostDevs) != len(m.HostDevs) {
		out.fresh = nil // over the cap, or a repeated dev: no proof at all
	}
	return LaunchBoundary{Launch: lb.Launch, Host: lb.Host, Profile: lb.Profile, Agent: lb.Agent, Session: lb.Session,
		Readback: lb.Readback, Denied: lb.Denied, Mounts: out, Egress: lb.Egress, Coverage: lb.Coverage}
}
