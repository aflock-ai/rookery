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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/nodesign"
)

// Launch is what the node holds once the shim's hello is in and the kernel
// state of the unit's main process has been read back.
type Launch struct {
	ID        string
	StartedAt time.Time // before the node asked systemd to start the unit
	Host      nodeevidence.Host
	Profile   nodeevidence.Profile
	UID       int
	Argv      []string
	Hello     nodeevidence.Hello
	Cgroup    string
	MainPID   int
	Readback  []nodeevidence.Fact
	Denied    []nodeevidence.DeniedPath
	// SameUIDOutsideUnit is coverage.same_uid_outside_unit; uid_exclusive is
	// true exactly when it is none-at-launch, so the two cannot disagree.
	// none-at-launch means no other process with this uid at launch time
	// (two stable scans), not exclusivity for the whole session.
	SameUIDOutsideUnit string
	// Mounts is the agent's mount table as read back after exec (v3). Nil
	// means nothing was read: the receipt then says so (unavailableMounts),
	// which fails B4m, so a node without the emitter is never credited.
	Mounts *nodeevidence.Mounts
	// Principal is the agent SPIFFE ID whose leaves the session key is
	// certified under (v4, session.principal). Nothing supplies one until a
	// tier-B principal is enrolled into node custody, so until then every
	// receipt is refused (alps2-node-signer.md section 5.4).
	Principal string
}

var (
	uuidRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hex64RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	factRE   = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	sourceRE = regexp.MustCompile(`^(node|shim):/`)
	// principalRE is session.principal's schema pattern: the one agent shape
	// fulcioca.AgentSPIFFEID renders, lowercase, no glob, no extra segment.
	principalRE = regexp.MustCompile(`^spiffe://[a-z0-9._-]+/tenant/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/agent/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Statement returns the in-toto statement bytes for l, subjects session-key
// (the shim's key) and node-key (nodePub). It refuses a launch whose profile
// digest is not BoundaryDigest of the profile, a session key that is not
// canonical P-256 DER, and any field outside the frozen enums.
func Statement(l Launch, nodePub crypto.PublicKey) ([]byte, error) {
	pred, sessionSHA, err := predicate(l)
	if err != nil {
		return nil, err
	}
	if !isP256(nodePub) {
		return nil, errors.New("receipt: node key is not ECDSA P-256")
	}
	nodeSHA, err := nodeevidence.SPKIDigest(nodePub)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(pred)
	if err != nil {
		return nil, err
	}
	stmt, err := intoto.NewStatementV1(nodeevidence.BoundaryPredicateType, body, map[string]cryptoutil.DigestSet{
		nodeevidence.SubjectSessionKey: {cryptoutil.DigestValue{Hash: crypto.SHA256}: sessionSHA},
		nodeevidence.SubjectNodeKey:    {cryptoutil.DigestValue{Hash: crypto.SHA256}: nodeSHA},
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(stmt)
}

func predicate(l Launch) (nodeevidence.LaunchBoundary, string, error) {
	var zero nodeevidence.LaunchBoundary
	if err := checkLaunch(l); err != nil {
		return zero, "", err
	}
	sessionSHA, err := sessionKeyDigest(l.Hello.SessionPubDERB64)
	if err != nil {
		return zero, "", err
	}
	argv, err := nodeevidence.ArgvDigest(l.Argv)
	if err != nil {
		return zero, "", err
	}
	h := l.Hello
	shim := func(sum string) nodeevidence.Measured {
		return nodeevidence.Measured{SHA256: sum, Source: nodeevidence.SourceShimMeasured}
	}
	interps := make([]nodeevidence.Interpreter, 0, len(h.Interpreters))
	for _, d := range h.Interpreters {
		interps = append(interps, nodeevidence.Interpreter{Path: d.Path, SHA256: d.SHA256, Source: nodeevidence.SourceShimMeasured})
	}
	return nodeevidence.LaunchBoundary{
		Launch: nodeevidence.Launch{
			ID: l.ID, StartedAt: l.StartedAt.UTC().Truncate(time.Second),
			UIDExclusive: l.SameUIDOutsideUnit == "none-at-launch",
		},
		Host:    l.Host,
		Profile: l.Profile,
		Agent: nodeevidence.Agent{UID: l.UID, ArgvSHA256: argv, Exe: shim(h.AgentExeSHA256),
			CilockExe: shim(h.CilockExeSHA256), EnvNamesSHA256: h.EnvNamesSHA256, Interpreters: interps},
		// v4's only custody. The key still comes from the hello until the node
		// generates it itself (S2); no receipt is issued in that window, since
		// nothing in the node supplies a Principal yet.
		Session: nodeevidence.Session{KeySHA256: sessionSHA, Cgroup: l.Cgroup, MainPID: l.MainPID,
			KeyCustody: nodeevidence.KeyCustodyNodeMemory, Principal: l.Principal},
		Readback: append([]nodeevidence.Fact{}, l.Readback...),
		Denied:   append([]nodeevidence.DeniedPath{}, l.Denied...),
		Egress:   nodeevidence.Egress{Mode: "none"},
		Coverage: nodeevidence.Coverage{LaterImages: "not-covered", SameUIDOutsideUnit: l.SameUIDOutsideUnit, Descendants: "cgroup"},
		Mounts:   mountsFor(l),
	}, sessionSHA, nil
}

// checkLaunch refuses a launch with any field the receipt cannot carry as is.
func checkLaunch(l Launch) error {
	if !uuidRE.MatchString(l.ID) || l.StartedAt.IsZero() {
		return errors.New("receipt: want a lowercase UUID launch id and a start time")
	}
	if l.Host.Kernel == "" || l.Host.Systemd == "" || l.Host.Polkit == "" {
		return errors.New("receipt: host kernel, systemd and polkit versions are required")
	}
	if want, err := nodeevidence.BoundaryDigest(l.Profile); err != nil || want != l.Profile.BoundarySHA256 {
		return fmt.Errorf("receipt: profile boundary_sha256 is not the digest of the profile (%v)", err)
	}
	return checkAgent(l)
}

// checkAgent refuses an agent, session or observation field the receipt
// cannot carry as is.
func checkAgent(l Launch) error {
	if l.UID < 1 || len(l.Argv) == 0 || len(l.Cgroup) == 0 || l.Cgroup[0] != '/' || l.MainPID < 1 {
		return errors.New("receipt: want an agent uid, argv, an absolute cgroup and a main pid")
	}
	for _, d := range []string{l.Hello.AgentExeSHA256, l.Hello.CilockExeSHA256, l.Hello.EnvNamesSHA256} {
		if !hex64RE.MatchString(d) {
			return errors.New("receipt: hello digests must be lowercase sha256")
		}
	}
	if err := nodeevidence.CheckInterpreters(l.Hello.Interpreters); err != nil {
		return fmt.Errorf("receipt: hello %w", err)
	}
	if !principalRE.MatchString(l.Principal) {
		return errors.New("receipt: want the agent principal's SPIFFE ID")
	}
	if !slices.Contains([]string{"none-at-launch", "present", "unknown"}, l.SameUIDOutsideUnit) {
		return fmt.Errorf("receipt: same_uid_outside_unit %q", l.SameUIDOutsideUnit)
	}
	if err := checkMounts(l.Mounts, l.MainPID); err != nil {
		return err
	}
	return checkObservations(l.Readback, l.Denied)
}

// unavailableMounts is what a receipt says when the node read no mount
// table: no digests (no bytes were read, so none are claimed), empty lists,
// and the pid it would have read.
func unavailableMounts(pid int) nodeevidence.Mounts {
	return nodeevidence.Mounts{Status: nodeevidence.StatusUnavailable, Source: "node:/proc/mountinfo", PID: pid,
		Agent: []nodeevidence.AgentMount{}, HostCover: []nodeevidence.HostMount{}, DeniedReal: []nodeevidence.DeniedReal{}}
}

func mountsFor(l Launch) nodeevidence.Mounts {
	if l.Mounts == nil {
		return unavailableMounts(l.MainPID)
	}
	m := *l.Mounts
	m.Agent = append([]nodeevidence.AgentMount{}, m.Agent...)
	m.HostCover = append([]nodeevidence.HostMount{}, m.HostCover...)
	m.DeniedReal = append([]nodeevidence.DeniedReal{}, m.DeniedReal...)
	return m
}

// checkMounts refuses a table the receipt cannot carry as is: a status or
// source outside the enums, a pid other than the session's main pid, an
// observed table without both digests, and a table over the cap, which is
// refused rather than truncated (B4m reads a cut table as a hole).
func checkMounts(m *nodeevidence.Mounts, mainPID int) error {
	if m == nil {
		return nil
	}
	switch {
	case !slices.Contains([]string{nodeevidence.StatusObserved, nodeevidence.StatusUnavailable, nodeevidence.StatusFailed}, m.Status),
		!slices.Contains([]string{"node:/proc/mountinfo", "shim:/proc/self/mountinfo"}, m.Source):
		return fmt.Errorf("receipt: mounts status %q or source %q", m.Status, m.Source)
	case m.PID != mainPID:
		return fmt.Errorf("receipt: mounts read pid %d, the session's main pid is %d", m.PID, mainPID)
	case m.Status == nodeevidence.StatusObserved && (!hex64RE.MatchString(m.AgentSHA256) || !hex64RE.MatchString(m.HostSHA256)):
		return errors.New("receipt: observed mounts need both mountinfo digests")
	case len(m.Agent) > nodeevidence.MaxAgentMounts || len(m.HostCover) > nodeevidence.MaxAgentMounts:
		return fmt.Errorf("receipt: mount table over %d entries", nodeevidence.MaxAgentMounts)
	}
	return nil
}

// sessionKeyDigest decodes the shim's session key and returns the digest the
// receipt commits to. The DER must be the canonical encoding of a P-256 key:
// the verifier digests the Fulcio leaf's SPKI, which is canonical, so any
// other spelling of the same key would never match (B7).
func sessionKeyDigest(b64 string) (string, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", errors.New("receipt: session key is not standard base64")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil || !isP256(pub) {
		return "", errors.New("receipt: session key is not an ECDSA P-256 SubjectPublicKeyInfo")
	}
	if canon, err := x509.MarshalPKIXPublicKey(pub); err != nil || !bytes.Equal(canon, der) {
		return "", errors.New("receipt: session key DER is not canonical")
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

func isP256(pub crypto.PublicKey) bool {
	k, ok := pub.(*ecdsa.PublicKey)
	return ok && k.Curve == elliptic.P256()
}

func checkObservations(facts []nodeevidence.Fact, denied []nodeevidence.DeniedPath) error {
	statuses := []string{nodeevidence.StatusObserved, nodeevidence.StatusConfigured, nodeevidence.StatusUnavailable, nodeevidence.StatusFailed}
	for _, f := range facts {
		if !factRE.MatchString(f.Fact) || !slices.Contains(statuses, f.Status) || !sourceRE.MatchString(f.Source) {
			return fmt.Errorf("receipt: read-back fact %q is malformed", f.Fact)
		}
	}
	for _, d := range denied {
		if len(d.Path) == 0 || d.Path[0] != '/' || !slices.Contains([]string{"session", "key", "socket"}, d.Kind) ||
			!slices.Contains([]string{"inaccessible", "accessible", "unavailable"}, d.Status) || !sourceRE.MatchString(d.Source) {
			return fmt.Errorf("receipt: denied path %q is malformed", d.Path)
		}
	}
	return nil
}

// Sign signs the statement with the node key and the platform TSA and returns
// the envelope bytes exactly as they will be stored and handed to the caller.
// A TSA failure is a refusal: there is no unstamped receipt.
func Sign(ctx context.Context, statement []byte, s cryptoutil.Signer, ts timestamp.Timestamper) ([]byte, error) {
	env, err := nodesign.SignEnvelopeWith(ctx, intoto.PayloadType, bytes.NewReader(statement), s, ts)
	if err != nil {
		return nil, fmt.Errorf("receipt: signing: %w", err)
	}
	return json.Marshal(env)
}
