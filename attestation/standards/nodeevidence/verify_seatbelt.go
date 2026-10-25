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
	"crypto/ecdsa"
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/attestation/intoto"
)

// verify_seatbelt.go, not verify_darwin.go: a _darwin.go name is a GOOS
// build constraint, and the verifier runs on every OS.
//
// The darwin rows of B4, B4m, B5 and B9 for a launch-boundary/v5 receipt
// (docs/design/planned/launch-boundary-v5-darwin.md section 3). verify picks
// them by the verified statement's type; nothing here runs for v4.

var (
	labelRe = regexp.MustCompile(`^com\.testifysec\.cilock-agent\.[a-z_][a-z0-9_-]*$`)
	userRe  = regexp.MustCompile(`^[a-z_][a-z0-9_-]*$`)
)

// darwinAttestationFormats are the registration formats of a Mac node key
// (cilockd-node-everywhere.md section 5.2).
var darwinAttestationFormats = []string{"APPLE_APP_ATTEST", "APPLE_MDA"}

// LabelPrefix is the launchd label of every agent box; the suffix is the
// agent's user name.
const LabelPrefix = "com.testifysec.cilock-agent."

// openDarwin reads a v5 statement exactly: every member name once and as
// spelled, none missing, no null but launch.ended_at. In Go a missing count
// or flag decodes as zero, which reads as "nothing happened".
func openDarwin(payload, predicate []byte) (*LaunchBoundaryV5, error) {
	if err := requireAll(payload, reflect.TypeOf(intoto.Statement{}), "statement"); err != nil {
		return nil, err
	}
	if err := requireAll(predicate, reflect.TypeOf(LaunchBoundaryV5{}), "predicate"); err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(predicate))
	d.DisallowUnknownFields()
	var lb LaunchBoundaryV5
	if err := d.Decode(&lb); err != nil {
		return nil, err
	}
	return &lb, nil
}

// shared is the v4 view of the members v5 carries unchanged, so the shared
// checks (B6, B7, B8, and checkPrivilege's launch id) read one shape. Its
// Session has no cgroup and no main pid: only checkMounts and checkMasked
// read those, and only checkLinux calls them.
func (lb *LaunchBoundaryV5) shared() LaunchBoundary {
	s := Session{KeySHA256: lb.Session.KeySHA256, KeyCustody: lb.Session.KeyCustody, Principal: lb.Session.Principal}
	return LaunchBoundary{Launch: lb.Launch, Agent: lb.Agent, Session: s, Readback: lb.Readback, Egress: lb.Egress}
}

// checkDarwin is B4, B4m, B5 and B9 for a v5 receipt.
func checkDarwin(f *failures, in Inputs, rc receipt, key *ecdsa.PublicKey, p Policy) {
	lb := rc.Darwin
	// B3 binds the receipt's OS to the key's: a v5 receipt is credited only
	// under a Mac attestation. node-registration/v2 has no Mac format, so
	// this refuses every v5 receipt until lane aat's registration lands, and
	// publishing the darwin sets can never credit a TPM node's v5 receipt
	// (Codex on #14857).
	if af := in.Registration.Predicate.AttestationFormat; !slices.Contains(darwinAttestationFormats, af) {
		f.add(CheckTPMAttested, "a launch-boundary/v5 receipt needs a Mac-attested node key; the node is %s", af)
	}
	checkSeatbeltProfile(f, lb.Profile, p)
	checkJob(f, lb.Session.Job, lb.Profile)
	checkStartSocket(f, lb.Readback)
	checkSandbox(f, lb.Sandbox, lb.Session.Job.AgentPID)
	checkDarwinReadback(f, lb)
	checkPrivilege(f, in, rc, key, p)
	if !lb.Launch.UIDExclusive {
		f.add(CheckCoverage, "the agent uid was not exclusive to the box at launch (shared-uid launches are capped at ALPS 1)")
	}
	if c := lb.Coverage; c.LaterImages != "not-covered" || c.SameUIDOutsideUnit != "none-at-launch" || c.Descendants != DescendantsES {
		f.add(CheckCoverage, "the coverage statement is %+v, want later_images=not-covered, same_uid_outside_unit=none-at-launch, descendants=%s", c, DescendantsES)
	}
}

// B4 darwin: a launchd-seatbelt box whose plist template and Seatbelt profile
// are both published, whose label names its user, and whose boundary digest
// recomputes. An empty published list publishes nothing.
func checkSeatbeltProfile(f *failures, pr ProfileSeatbelt, p Policy) {
	if pr.Kind != ProfileKindLaunchdSeatbelt || !labelRe.MatchString(pr.Label) || !userRe.MatchString(pr.User) || pr.Label != LabelPrefix+pr.User {
		f.add(CheckProfile, "profile %s %q for user %q is not a %s box named for its user", pr.Kind, pr.Label, pr.User, LabelPrefix+"<user>")
	}
	if !isHex64(pr.PlistTemplateSHA256) || !slices.Contains(p.PublishedPlistTemplates, pr.PlistTemplateSHA256) {
		f.add(CheckProfile, "boundary profile not published: plist template %s is not in the published darwin set", pr.PlistTemplateSHA256)
	}
	if !isHex64(pr.SeatbeltSHA256) || !slices.Contains(p.PublishedSeatbeltProfiles, pr.SeatbeltSHA256) {
		f.add(CheckProfile, "boundary profile not published: Seatbelt profile %s is not in the published darwin set", pr.SeatbeltSHA256)
	}
	if d, err := BoundaryDigestV5(pr); err != nil || d != pr.BoundarySHA256 {
		f.add(CheckProfile, "boundary_sha256 %s does not recompute from the darwin profile", pr.BoundarySHA256)
	}
}

// B4 darwin: the session's job is this box's, started, with a pid, and an
// agent pid that is not the job's: the job's process is the unsandboxed
// observer (launch-boundary-v5-darwin.md section 2.2).
func checkJob(f *failures, j LaunchdJob, pr ProfileSeatbelt) {
	if j.Label != pr.Label || j.Runs < 1 || j.PID < 1 {
		f.add(CheckProfile, "session job %q runs %d pid %d is not a started job of the box %q", j.Label, j.Runs, j.PID, pr.Label)
	}
	if j.AgentPID < 1 || j.AgentPID == j.PID {
		f.add(CheckProfile, "session job agent pid %d is not a pid other than the job's %d", j.AgentPID, j.PID)
	}
	if !cdHashRe.MatchString(j.AgentCDHash) {
		f.add(CheckProfile, "session job agent_cdhash %q is not a 40-hex cdhash: the agent image is unnamed or unsigned", j.AgentCDHash)
	}
}

// cdHashRe is a cdhash as csops(CS_OPS_CDHASH) reports it: 20 bytes, lowercase hex.
var cdHashRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

// startSocketFacts are the start socket's read-back rows B4 darwin requires
// and the one value each must have. The socket's owner and mode are the
// box's authorisation: without them launchd makes it root:daemon 0666 and
// any uid starts the box (M1, cilockd-node-everywhere.md section 8.1). The
// template is published with the owner as a placeholder, so this reading of
// the live socket is the only evidence of who could start the launch.
var startSocketFacts = []Fact{
	{Fact: FactStartSocketMode, Value: "0600"},
	{Fact: FactStartSocketOwnerIsNode, Value: factTrue},
}

// B4 darwin: each start socket fact read by the node, observed, exactly
// once, with its one admitted value.
func checkStartSocket(f *failures, readback []Fact) {
	for _, want := range startSocketFacts {
		seen := 0
		for _, x := range readback {
			if x.Fact != want.Fact {
				continue
			}
			seen++
			if x.Status != StatusObserved || !strings.HasPrefix(x.Source, "node:") || x.Value != want.Value {
				f.add(CheckProfile, "read-back %s = %q (%s from %s), want %q observed by the node", x.Fact, x.Value, x.Status, x.Source, want.Value)
			}
		}
		if seen != 1 {
			f.add(CheckProfile, "read-back %s appears %d times, want exactly once", want.Fact, seen)
		}
	}
}

// B4m darwin: the node read the sandbox, IP networking is denied, and every
// required denied path is denied or observed absent, exactly once. Only the node's own reading
// is Observed; a shim's is Declared and not credited (design decision 3).
func checkSandbox(f *failures, s Sandbox, agentPID int) {
	if s.Status != StatusObserved || s.Source != "node:sandbox_check" {
		f.add(CheckMounts, "the sandbox was not observed by the node (%s from %s)", s.Status, s.Source)
		return
	}
	if s.PID < 1 || s.PID != agentPID {
		f.add(CheckMounts, "the sandbox was read on pid %d, not the box's agent pid %d", s.PID, agentPID)
	}
	if s.NetworkIP != "denied" {
		f.add(CheckMounts, "the sandbox allows IP networking (%s)", s.NetworkIP)
	}
	seen := map[string]int{}
	for _, d := range s.DeniedPaths {
		seen[d.Path]++
		if slices.Contains(RequiredDarwinDeniedPaths, d.Path) && d.Status != "denied" && d.Status != DeniedObservedAbsent {
			f.add(CheckMounts, "denied path %s is %s in the sandbox", d.Path, d.Status)
		}
	}
	for _, p := range RequiredDarwinDeniedPaths {
		if seen[p] != 1 {
			f.add(CheckMounts, "denied path %s appears %d times in the sandbox read-back, want exactly once", p, seen[p])
		}
	}
}

// B5 darwin read-back: the box runs as the agent uid, read once, and no fact
// failed. There is no capability set or network namespace to read; the
// privilege half is the launch-privilege statement (checkPrivilege).
func checkDarwinReadback(f *failures, lb *LaunchBoundaryV5) {
	seen := 0
	for _, x := range lb.Readback {
		if x.Status == StatusFailed {
			f.add(CheckReadback, "read-back %s failed", x.Fact)
		}
		if x.Fact != FactUID {
			continue
		}
		seen++
		if x.Status != StatusObserved || lb.Agent.UID <= 0 || x.Value != strconv.Itoa(lb.Agent.UID) {
			f.add(CheckReadback, "read-back uid = %q (%s), want the observed agent uid %d", x.Value, x.Status, lb.Agent.UID)
		}
	}
	if seen != 1 {
		f.add(CheckReadback, "read-back uid appears %d times, want exactly once", seen)
	}
	if lb.Egress.Mode != EgressModeNone {
		f.add(CheckReadback, "egress mode %q, want none", lb.Egress.Mode)
	}
}

// SignerPeerPlacementProven reports whether readback proves every sign.sock
// peer was inside the box: exactly one signer_peer_placement row, observed
// by the node, placed by the ES tree. A declared row, a configured,
// unavailable or failed one, a duplicate, or none at all is not proof, so
// no row or policy that needs proven placement credits a Mac node today.
func SignerPeerPlacementProven(readback []Fact) bool {
	var rows []Fact
	for _, x := range readback {
		if x.Fact == FactSignerPeerPlacement {
			rows = append(rows, x)
		}
	}
	return len(rows) == 1 && rows[0].Status == StatusObserved && strings.HasPrefix(rows[0].Source, "node:") &&
		rows[0].Value == PlacementESTree
}
