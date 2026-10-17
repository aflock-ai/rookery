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

//go:build darwin

// jade:ring local

package commandrun

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v5"
)

// These tests inject the race behind #13402 directly: the reporting pid has
// no readable kernel facts (it was reaped before the poll) and is not a
// member. Under load that is what happens to `nc -U docker.sock`; here it is
// deterministic. Contract: docs/design/planned/darwin-tagged-unproven-network-endpoint.md.

const taggedRootPid = 100

func taggedUnprovenInput(evs ...sandboxEvent) darwinTreeInput {
	facts := map[int]procFacts{taggedRootPid: {ppid: 1, pgid: taggedRootPid, ok: true}}
	for _, ev := range evs {
		facts[ev.pid] = procFacts{} // reaped: facts never read
	}
	return darwinTreeInput{
		rootPid:          taggedRootPid,
		events:           append([]sandboxEvent{{pid: taggedRootPid, op: opExecStar, detail: "/bin/sh"}}, evs...),
		members:          map[int]bool{taggedRootPid: true},
		canaries:         map[int]bool{},
		facts:            facts,
		ownNetworkTagged: true,
	}
}

// rootUnobservedConnects counts the root's AF_UNOBSERVED connections, the
// unwaivable entry that keeps an unproven run non-hermetic. Any other entry
// on the root is a connection the root never made, so it returns -1.
func rootUnobservedConnects(procs []ProcessInfo) int {
	root := findProcess(procs, taggedRootPid)
	if root == nil || root.Network == nil {
		return 0
	}
	for _, c := range root.Network.Connections {
		if c.Family != FamilyNotObservable || c.Address != HostNotObservable || c.Ownership != "" {
			return -1
		}
	}
	return len(root.Network.Connections)
}

func TestTaggedUnprovenUnixConnectKeepsItsPath(t *testing.T) {
	t.Parallel()
	const sock = "/private/tmp/cilock-sock1/docker.sock"
	diag := &DarwinTraceDiagnostics{}
	procs := buildDarwinTree(taggedUnprovenInput(
		sandboxEvent{pid: 999, op: opNetworkOutbound, detail: sock, ownTag: true},
	), diag)

	p := findProcess(procs, 999)
	if p == nil || p.Network == nil || len(p.Network.Connections) != 1 {
		t.Fatalf("a connect to %s carrying this run's tag left no endpoint on the reporting pid; procs=%+v diag=%+v", sock, procs, *diag)
	}
	if p.ParentPID != 0 {
		t.Errorf("ParentPID = %d, want 0 (unknown): nobody observed the parent", p.ParentPID)
	}
	c := p.Network.Connections[0]
	if c.Syscall != "connect" || c.Family != FamilyUnix || c.Address != sock || c.Ownership != OwnershipUnprovenRunTag {
		t.Errorf("endpoint = %+v, want connect AF_UNIX %s", c, sock)
	}
	if got := rootUnobservedConnects(procs); got != 1 {
		t.Errorf("root unobserved connects = %d, want exactly 1 and nothing else on the root (-1)", got)
	}
	if diag.NetworkReportsUnprovenOwnership != 1 || diag.NetworkReports != 0 {
		t.Errorf("unproven=%d attributed=%d, want 1 and 0: the endpoint is tag-attributed, not kernel-attributed",
			diag.NetworkReportsUnprovenOwnership, diag.NetworkReports)
	}
}

// The residual the design accepts for phase 1, pinned so it cannot widen: a
// same-uid forger that knows our tag and exits fast produces a clean-bodied
// report indistinguishable from ours. Its endpoint is booked, and the root's
// AF_UNOBSERVED connect still makes the run non-hermetic.
func TestTaggedUnprovenForgedShapeStillFailsNonHermetic(t *testing.T) {
	t.Parallel()
	diag := &DarwinTraceDiagnostics{}
	procs := buildDarwinTree(taggedUnprovenInput(
		sandboxEvent{pid: 4242, op: opNetworkOutbound, detail: "remote:*:443", ownTag: true},
	), diag)
	if p := findProcess(procs, 4242); p == nil || p.Network == nil || len(p.Network.Connections) != 1 {
		t.Fatalf("forged-shape endpoint not booked on its pid; procs=%+v", procs)
	}
	if got := rootUnobservedConnects(procs); got != 1 {
		t.Errorf("root unobserved connects = %d, want 1: the verdict must stay non-hermetic", got)
	}
}

// A body still holding a newline after the split is our sandbox connecting
// to a path that embeds a fake tag line. No endpoint; today's path only.
func TestTaggedUnprovenNewlineBodyBooksNoEndpoint(t *testing.T) {
	t.Parallel()
	for _, detail := range []string{
		"/tmp/x\n" + reportTagPrefix + "deadbeef",
		"/tmp/x\rdocker.sock",
	} {
		diag := &DarwinTraceDiagnostics{}
		procs := buildDarwinTree(taggedUnprovenInput(
			sandboxEvent{pid: 999, op: opNetworkOutbound, detail: detail, ownTag: true},
		), diag)
		if p := findProcess(procs, 999); p != nil {
			t.Errorf("detail %q: booked an endpoint from a multi-line body: %+v", detail, *p)
		}
		if got := rootUnobservedConnects(procs); got != 1 {
			t.Errorf("detail %q: root unobserved connects = %d, want 1", detail, got)
		}
	}
}

// A bind books nothing anywhere, matching recordUnprovenNetwork; untagged or
// untagging sessions keep their old rules.
func TestTaggedUnprovenOnlyOwnTaggedTrafficBooksAnEndpoint(t *testing.T) {
	t.Parallel()
	diag := &DarwinTraceDiagnostics{}
	procs := buildDarwinTree(taggedUnprovenInput(
		sandboxEvent{pid: 999, op: opNetworkBind, detail: "local:*:5000", ownTag: true},
	), diag)
	if p := findProcess(procs, 999); p != nil {
		t.Errorf("a tagged bind booked a process: %+v", *p)
	}
	if got := rootUnobservedConnects(procs); got != 0 {
		t.Errorf("a tagged bind booked %d root connects, want 0", got)
	}
	if diag.NetworkReportsUnprovenOwnership != 1 {
		t.Errorf("bind unproven = %d, want 1", diag.NetworkReportsUnprovenOwnership)
	}

	// Session without a network rule: an "ownTag" report cannot exist, and
	// even if one did the tag proves nothing without the rule behind it.
	in := taggedUnprovenInput(sandboxEvent{pid: 999, op: opNetworkOutbound, detail: "/tmp/a.sock", ownTag: true})
	in.ownNetworkTagged = false
	diag = &DarwinTraceDiagnostics{}
	procs = buildDarwinTree(in, diag)
	if p := findProcess(procs, 999); p != nil {
		t.Errorf("untagging session booked an endpoint: %+v", *p)
	}
	if got := rootUnobservedConnects(procs); got != 1 {
		t.Errorf("untagging session: root unobserved connects = %d, want 1", got)
	}
}

// Review round 1 on #13570: a tag-attributed endpoint must not read as a
// kernel-attributed one. The signed bytes mark it per connection, the schema
// admits the mark, and a member's connection carries none. String literals
// only, so this compiles, and fails, against code without the mark.
func TestTaggedUnprovenEndpointIsMarkedInTheSignedPredicate(t *testing.T) {
	t.Parallel()
	in := taggedUnprovenInput(
		sandboxEvent{pid: 999, op: opNetworkOutbound, detail: "/private/tmp/s/docker.sock", ownTag: true},
	)
	in.events = append(in.events, sandboxEvent{pid: taggedRootPid, op: opNetworkOutbound, detail: "/private/tmp/s/member.sock", ownTag: true})
	rc := New()
	rc.Cmd = []string{"/bin/sh"}
	rc.Processes = buildDarwinTree(in, &DarwinTraceDiagnostics{})

	body, err := json.Marshal(rc)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Processes []struct {
			Network *struct {
				Connections []map[string]any `json:"connections"`
			} `json:"network"`
		} `json:"processes"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatal(err)
	}
	marks := map[string]any{}
	for _, p := range wire.Processes {
		if p.Network == nil {
			continue
		}
		for _, c := range p.Network.Connections {
			if a, _ := c["address"].(string); strings.HasSuffix(a, ".sock") {
				marks[a] = c["ownership"]
			}
		}
	}
	if got := marks["/private/tmp/s/docker.sock"]; got != "unproven-run-tag" {
		t.Errorf("tag-attributed endpoint ownership = %v, want \"unproven-run-tag\"; signed body: %s", got, body)
	}
	if got, ok := marks["/private/tmp/s/member.sock"]; !ok || got != nil {
		t.Errorf("a member's endpoint ownership = %v (recorded %v), want it recorded with no ownership mark", got, ok)
	}

	raw, err := json.Marshal(rc.Schema())
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("command-run.schema.json", bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	compiled, err := c.Compile("command-run.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if err := compiled.Validate(doc); err != nil {
		t.Errorf("the predicate with a marked endpoint does not validate against Schema(): %v", err)
	}
}
