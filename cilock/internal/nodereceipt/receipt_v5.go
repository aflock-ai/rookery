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

package nodereceipt

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// LaunchDarwin is what a Mac node holds once the shim's hello is in and the
// box's job has been read back (launch-boundary-v5-darwin.md section 2.1).
// It has no cgroup and no mount table: the launchd job stands where the
// unit's cgroup and main pid do on Linux.
type LaunchDarwin struct {
	ID         string
	StartedAt  time.Time // before the node connected to the start socket
	Host       nodeevidence.HostDarwin
	Profile    nodeevidence.ProfileSeatbelt
	UID        int
	Argv       []string
	Hello      nodeevidence.Hello
	SessionKey crypto.PublicKey
	Job        nodeevidence.LaunchdJob
	Readback   []nodeevidence.Fact
	// Sandbox is the node's sandbox_check reading. Nil means nothing was
	// read: the receipt then says unavailable, which B4m refuses, so a node
	// without the reader is never credited.
	Sandbox            *nodeevidence.Sandbox
	SameUIDOutsideUnit string
	Principal          string
}

// StatementV5 is Statement for a Mac: the launch-boundary/v5 statement bytes
// for l, subjects session-key and node-key. It refuses what the receipt
// cannot stand behind: a profile whose digest does not recompute, a job that
// is not the box's, a sandbox reading on another pid or one that claims
// what it did not read, and every field outside the frozen enums.
func StatementV5(l LaunchDarwin, nodePub crypto.PublicKey) ([]byte, error) {
	if err := checkLaunchDarwin(l); err != nil {
		return nil, err
	}
	if !isP256(nodePub) || !isP256(l.SessionKey) {
		return nil, errors.New("receipt: node and session keys must be ECDSA P-256")
	}
	sessionSHA, err := nodeevidence.SPKIDigest(l.SessionKey)
	if err != nil {
		return nil, err
	}
	nodeSHA, err := nodeevidence.SPKIDigest(nodePub)
	if err != nil {
		return nil, err
	}
	argv, err := nodeevidence.ArgvDigest(l.Argv)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(predicateV5(l, sessionSHA, argv))
	if err != nil {
		return nil, err
	}
	stmt, err := intoto.NewStatementV1(nodeevidence.BoundaryV5PredicateType, body, map[string]cryptoutil.DigestSet{
		nodeevidence.SubjectSessionKey: {cryptoutil.DigestValue{Hash: crypto.SHA256}: sessionSHA},
		nodeevidence.SubjectNodeKey:    {cryptoutil.DigestValue{Hash: crypto.SHA256}: nodeSHA},
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(stmt)
}

func predicateV5(l LaunchDarwin, sessionSHA, argv string) nodeevidence.LaunchBoundaryV5 {
	h := l.Hello
	shim := func(sum string) nodeevidence.Measured {
		return nodeevidence.Measured{SHA256: sum, Source: nodeevidence.SourceShimMeasured}
	}
	interps := make([]nodeevidence.Interpreter, 0, len(h.Interpreters))
	for _, d := range h.Interpreters {
		interps = append(interps, nodeevidence.Interpreter{Path: d.Path, SHA256: d.SHA256, Source: nodeevidence.SourceShimMeasured})
	}
	sandbox := unavailableSandbox()
	if l.Sandbox != nil {
		sandbox = *l.Sandbox
		sandbox.DeniedPaths = append([]nodeevidence.SandboxDenied{}, l.Sandbox.DeniedPaths...)
	}
	return nodeevidence.LaunchBoundaryV5{
		Launch: nodeevidence.Launch{
			ID: l.ID, StartedAt: l.StartedAt.UTC().Truncate(time.Second),
			UIDExclusive: l.SameUIDOutsideUnit == noneAtLaunch,
		},
		Host:    l.Host,
		Profile: l.Profile,
		Agent: nodeevidence.Agent{UID: l.UID, ArgvSHA256: argv, Exe: shim(h.AgentExeSHA256),
			CilockExe: shim(h.CilockExeSHA256), EnvNamesSHA256: h.EnvNamesSHA256, Interpreters: interps},
		Session: nodeevidence.SessionDarwin{KeySHA256: sessionSHA, KeyCustody: nodeevidence.KeyCustodyNodeMemory,
			Principal: l.Principal, Job: l.Job},
		Readback: append([]nodeevidence.Fact{}, l.Readback...),
		Sandbox:  sandbox,
		Egress:   nodeevidence.Egress{Mode: nodeevidence.EgressModeNone},
		Coverage: nodeevidence.CoverageV5{LaterImages: "not-covered", SameUIDOutsideUnit: l.SameUIDOutsideUnit,
			Descendants: nodeevidence.DescendantsES},
	}
}

// unavailableSandbox is what a receipt says when the node read no sandbox:
// no pid, nothing denied, IP unknown.
func unavailableSandbox() nodeevidence.Sandbox {
	return nodeevidence.Sandbox{Status: nodeevidence.StatusUnavailable, Source: sandboxSource,
		NetworkIP: sandboxUnknown, DeniedPaths: []nodeevidence.SandboxDenied{}}
}

// sandboxSource is the one sandbox reader the node is: its own sandbox_check.
const sandboxSource = "node:sandbox_check"

// noneAtLaunch is coverage.same_uid_outside_unit when the uid was exclusive.
const noneAtLaunch = "none-at-launch"

// sandboxAnswers are a sandbox row's and network_ip's three answers; unknown
// is the one an unread sandbox gives.
var sandboxAnswers = []string{"denied", "allowed", sandboxUnknown}

const sandboxUnknown = "unknown"

func checkLaunchDarwin(l LaunchDarwin) error {
	if !uuidRE.MatchString(l.ID) || l.StartedAt.IsZero() {
		return errors.New("receipt: want a lowercase UUID launch id and a start time")
	}
	if l.Host.OS != "darwin" || l.Host.OSVersion == "" || l.Host.Kernel == "" || l.Host.Launchd == "" {
		return errors.New("receipt: a darwin host with its macOS, kernel and launchd versions is required")
	}
	if err := checkBox(l.Profile, l.Job); err != nil {
		return err
	}
	if l.UID < 1 || len(l.Argv) == 0 {
		return errors.New("receipt: want an agent uid and argv")
	}
	if err := checkHello(l.Hello, l.Principal, l.SameUIDOutsideUnit); err != nil {
		return err
	}
	if err := checkSandbox(l.Sandbox, l.Job.AgentPID); err != nil {
		return err
	}
	return checkObservations(l.Readback, nil)
}

// checkBox refuses a profile that is not a launchd-seatbelt box named for
// its user or whose digest does not recompute, and a job that is not that
// box's, started, with a pid and an agent pid that is not the job's (the
// job's process is the unsandboxed observer).
func checkBox(p nodeevidence.ProfileSeatbelt, j nodeevidence.LaunchdJob) error {
	if p.Kind != nodeevidence.ProfileKindLaunchdSeatbelt || p.Label != nodeevidence.LabelPrefix+p.User {
		return fmt.Errorf("receipt: profile %s %q is not a launchd-seatbelt box named for its user", p.Kind, p.Label)
	}
	if want, err := nodeevidence.BoundaryDigestV5(p); err != nil || want != p.BoundarySHA256 {
		return fmt.Errorf("receipt: profile boundary_sha256 is not the digest of the profile (%v)", err)
	}
	if j.Label != p.Label || j.Runs < 1 || j.PID < 1 {
		return fmt.Errorf("receipt: job %q runs %d pid %d is not a started job of the box %q", j.Label, j.Runs, j.PID, p.Label)
	}
	if j.AgentPID < 1 || j.AgentPID == j.PID {
		return fmt.Errorf("receipt: agent pid %d is not a pid other than the job's %d", j.AgentPID, j.PID)
	}
	if !cdHashRE.MatchString(j.AgentCDHash) {
		return fmt.Errorf("receipt: agent cdhash %q is not 40 lowercase hex: an unsigned agent is never named", j.AgentCDHash)
	}
	return nil
}

// checkHello is checkAgent's half that is the same on every OS: the shim's
// digests, the interpreter chain, the principal and the coverage enum.
func checkHello(h nodeevidence.Hello, principal, sameUID string) error {
	for _, d := range []string{h.AgentExeSHA256, h.CilockExeSHA256, h.EnvNamesSHA256} {
		if !hex64RE.MatchString(d) {
			return errors.New("receipt: hello digests must be lowercase sha256")
		}
	}
	if err := nodeevidence.CheckInterpreters(h.Interpreters); err != nil {
		return fmt.Errorf("receipt: hello %w", err)
	}
	if !principalRE.MatchString(principal) {
		return errors.New("receipt: want the agent principal's SPIFFE ID")
	}
	if !slices.Contains([]string{noneAtLaunch, "present", sandboxUnknown}, sameUID) {
		return fmt.Errorf("receipt: same_uid_outside_unit %q", sameUID)
	}
	return nil
}

// checkSandbox refuses a reading the receipt cannot carry as is: an observed
// one names the agent's pid (M2: sandbox_check answers 1 for a dead pid),
// and any other names no pid, no denial and an unknown network.
func checkSandbox(s *nodeevidence.Sandbox, agentPID int) error {
	if s == nil {
		return nil
	}
	if s.Source != sandboxSource {
		return fmt.Errorf("receipt: sandbox source %q", s.Source)
	}
	for _, d := range s.DeniedPaths {
		if len(d.Path) == 0 || d.Path[0] != '/' || !slices.Contains(sandboxAnswers, d.Status) {
			return fmt.Errorf("receipt: sandbox row %q is malformed", d.Path)
		}
	}
	switch s.Status {
	case nodeevidence.StatusObserved:
		if s.PID != agentPID || !slices.Contains(sandboxAnswers, s.NetworkIP) {
			return fmt.Errorf("receipt: sandbox read on pid %d, the box's agent is %d", s.PID, agentPID)
		}
	case nodeevidence.StatusUnavailable, nodeevidence.StatusFailed:
		if s.PID != 0 || s.NetworkIP != sandboxUnknown || len(s.DeniedPaths) != 0 {
			return errors.New("receipt: an unread sandbox claims a pid, a network or a denial")
		}
	default:
		return fmt.Errorf("receipt: sandbox status %q", s.Status)
	}
	return nil
}
