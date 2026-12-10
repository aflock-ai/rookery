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

// Package agentsession records a checkpoint of a coding-agent session on an
// attested action (docs/design/planned/agent-sessions.md 13.1): which session
// the action ran in, and the RFC 6962 head of the session's transcript log at
// that moment, with the consistency proof from the previous checkpoint. It
// carries no transcript text.
//
// # What it is worth
//
// The head commits to the transcript as the harness wrote it, so the record
// is Observed (harness) at best. Its signature time dates the checkpoint.
// It is in the "satisfies nothing" family (judge-api/pkg/pushpolicy
// agentObservationKeys and the edge twin): no policy assertion can be met by
// it, and the session is never an identity.
//
// # What it deliberately does not do
//
// It implements attestation.Attestor and nothing else: no Subjecter,
// Materialer, Producer, BackReffer or Exporter. It takes no options: cilock
// adds it, filled, to the collection of an action it signs while the agent's
// session is live, and refuses to sign a record that is malformed, whose id
// does not recompute, or whose proof does not verify.
package agentsession

import (
	"crypto/sha1" //nolint:gosec // UUIDv5 is defined over SHA-1 (RFC 9562 5.5); it names, it does not protect
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/invopop/jsonschema"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
)

const (
	Name    = "agent-session"
	Type    = "https://aflock.ai/attestations/agent-session/v0.2"
	RunType = attestation.PreMaterialRunType

	// nsAgentSession is the UUIDv5 namespace of every session id
	// (cilock/agentevent/session.go NSAgentSession).
	nsAgentSession = "ae3d75b7-c1b4-4926-9dd6-e41fe5ea6dc4"
	noNode         = "none"
	maxProof       = 64
)

//go:embed detector.yaml
var detectorYAML []byte

// Attestor only. The assertion below is load-bearing and pinned by a test.
var _ attestation.Attestor = (*Attestor)(nil)

// Closed sets of the contract.
var (
	Actions   = []string{"run", "attest", "review", "mint", "push"}
	Harnesses = []string{"claude-code", "codex", "opencode", "git"}
	Tiers     = []string{"hooks", "plugin", "launcher", "git"}
)

var (
	uuidRE    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hex64RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hex32RE   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	adapterRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]{1,64})?$`)
)

// Session names the session; every input of its id is here, so a verifier
// recomputes the id and compares Agent with the signer.
type Session struct {
	ID             string `json:"id"`
	Agent          string `json:"agent"`
	Node           string `json:"node"`
	StartedAt      string `json:"startedAt"`
	Nonce          string `json:"nonce"`
	Parent         string `json:"parent,omitempty"`
	Harness        string `json:"harness" jsonschema:"enum=claude-code,enum=codex,enum=opencode,enum=git"`
	HarnessSession string `json:"harnessSession,omitempty"`
}

// Head is an RFC 6962 tree head of the session log.
type Head struct {
	Size uint64 `json:"size"`
	Root string `json:"root"`
}

// Segment is the uploaded object holding records [From, To).
type Segment struct {
	SHA256 string `json:"sha256"`
	From   uint64 `json:"from"`
	To     uint64 `json:"to"`
	Bytes  int64  `json:"bytes"`
}

// Capture is how the log was kept.
type Capture struct {
	Tier           string `json:"tier" jsonschema:"enum=hooks,enum=plugin,enum=launcher,enum=git"`
	Adapter        string `json:"adapter"`
	AdapterVersion string `json:"adapterVersion,omitempty"`
}

// Attestor's exported fields are the predicate.
type Attestor struct {
	Session          Session  `json:"session"`
	Action           string   `json:"action" jsonschema:"enum=run,enum=attest,enum=review,enum=mint,enum=push"`
	TreeHead         Head     `json:"treeHead"`
	Previous         *Head    `json:"previous,omitempty"`
	AdmittedRevision *uint64  `json:"admittedRevision,omitempty"`
	Consistency      []string `json:"consistency"`
	Segment          *Segment `json:"segment,omitempty"`
	Epoch            int      `json:"epoch"`
	Capture          Capture  `json:"capture"`

	filled bool
}

// New is the registry's empty attestor; it refuses to attest, since only
// cilock fills one (NewCheckpoint).
func New() *Attestor { return &Attestor{Consistency: []string{}} }

// NewCheckpoint returns a filled attestor, or why the record would be
// malformed. Consistency nil is recorded as [].
func NewCheckpoint(a Attestor) (*Attestor, error) {
	if a.Consistency == nil {
		a.Consistency = []string{}
	}
	if err := a.check(); err != nil {
		return nil, fmt.Errorf("agent-session: %w", err)
	}
	a.filled = true
	return &a, nil
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }
func (a *Attestor) Schema() *jsonschema.Schema   { return jsonschema.Reflect(a) }

func init() {
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor { return New() })
	detection.Register(Name, detectorYAML)
}

// ErrNotFilled is returned by Attest for an attestor cilock did not fill.
var ErrNotFilled = errors.New("agent-session takes no options: cilock adds it to an attested action while the agent's session is live (cilock session start)")

// Attest records the checkpoint cilock filled. It reads nothing from the
// machine. The one exception is the catalog's hermetic fixture: inside a test
// binary only, an unfilled attestor replays the recorded record in ReplayEnv
// through NewCheckpoint, so the replay is held to every check a filled record
// is. A cilock binary never takes a record from its environment.
func (a *Attestor) Attest(_ *attestation.AttestationContext) error {
	if !a.filled {
		return a.replay()
	}
	return a.check()
}

// ReplayEnv holds a recorded agent-session record (its predicate JSON) that a
// test binary replays; see Attest.
const ReplayEnv = "AGENT_SESSION_TESTKIT_REPLAY"

func (a *Attestor) replay() error {
	raw := os.Getenv(ReplayEnv)
	if raw == "" || !testing.Testing() {
		return ErrNotFilled
	}
	var rec Attestor
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return fmt.Errorf("the replayed agent-session record: %w", err)
	}
	cp, err := NewCheckpoint(rec)
	if err != nil {
		return err
	}
	*a = *cp
	return nil
}

// SessionID is UUIDv5(namespace, agent "\n" node "\n" startedAt "\n" nonce).
func SessionID(agent, node, startedAt, nonce string) string {
	ns, _ := hex.DecodeString(strings.ReplaceAll(nsAgentSession, "-", ""))
	h := sha1.New() //nolint:gosec // see the import
	h.Write(ns)
	h.Write([]byte(agent + "\n" + node + "\n" + startedAt + "\n" + nonce))
	b := h.Sum(nil)[:16]
	b[6] = 0x50 | (b[6] & 0x0f)
	b[8] = 0x80 | (b[8] & 0x3f)
	s := hex.EncodeToString(b)
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32]
}

func (a *Attestor) check() error {
	if err := a.Session.check(); err != nil {
		return err
	}
	if !slices.Contains(Actions, a.Action) {
		return fmt.Errorf("action %q is not one of %v", a.Action, Actions)
	}
	if a.Epoch < 0 {
		return errors.New("epoch is negative")
	}
	if err := a.Capture.check(); err != nil {
		return err
	}
	if (a.AdmittedRevision != nil) != (a.Action == "push") {
		return errors.New("admittedRevision is carried by a push checkpoint, and only by one")
	}
	if err := a.checkProof(); err != nil {
		return err
	}
	return a.checkSegment()
}

// isSPIFFEID reports a SPIFFE ID as the SPIFFE ID standard (section 2)
// defines it: spiffe://, a non-empty trust domain of lowercase letters,
// digits, dots, dashes and underscores, and a path of non-empty segments of
// letters, digits, dots, dashes and underscores, none of them "." or "..";
// no port, user, query or fragment.
func isSPIFFEID(id string) bool {
	rest, ok := strings.CutPrefix(id, "spiffe://")
	if !ok {
		return false
	}
	td, path, _ := strings.Cut(rest, "/")
	if !spiffeTrustDomainRE.MatchString(td) {
		return false
	}
	if path == "" {
		return !strings.HasSuffix(rest, "/")
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." || !spiffeSegmentRE.MatchString(seg) {
			return false
		}
	}
	return true
}

var (
	spiffeTrustDomainRE = regexp.MustCompile(`^[a-z0-9._-]+$`)
	spiffeSegmentRE     = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

func (s Session) check() error {
	if _, err := time.Parse(time.RFC3339Nano, s.StartedAt); err != nil || !strings.HasSuffix(s.StartedAt, "Z") {
		return errors.New("session startedAt is not RFC 3339 UTC")
	}
	switch {
	case !isSPIFFEID(s.Agent):
		return errors.New("session agent is not a SPIFFE ID")
	case s.Node != noNode && !isSPIFFEID(s.Node):
		return errors.New(`session node is neither a SPIFFE ID nor "none"`)
	case !hex32RE.MatchString(s.Nonce):
		return errors.New("session nonce is not 32 lowercase hex")
	case !uuidRE.MatchString(s.ID) || SessionID(s.Agent, s.Node, s.StartedAt, s.Nonce) != s.ID:
		return errors.New("session id does not recompute from its agent, node, start and nonce")
	case s.Parent != "" && (!uuidRE.MatchString(s.Parent) || s.Parent == s.ID):
		return errors.New("session parent is not another session's lowercase UUID")
	case !slices.Contains(Harnesses, s.Harness):
		return fmt.Errorf("session harness %q is not one of %v", s.Harness, Harnesses)
	case s.HarnessSession != "" && !uuidRE.MatchString(s.HarnessSession):
		return errors.New("session harnessSession is not a lowercase UUID")
	}
	return nil
}

func (c Capture) check() error {
	switch {
	case !slices.Contains(Tiers, c.Tier):
		return fmt.Errorf("capture tier %q is not one of %v", c.Tier, Tiers)
	case !adapterRE.MatchString(c.Adapter):
		return fmt.Errorf("capture adapter must match %s", adapterRE)
	case c.AdapterVersion != "" && !versionRE.MatchString(c.AdapterVersion):
		return errors.New("capture adapterVersion is not a semantic version")
	}
	return nil
}

// checkProof verifies Consistency from Previous to TreeHead, so a record that
// does not prove its own continuity is never signed.
func (a *Attestor) checkProof() error {
	cur, err := decode(a.TreeHead.Root)
	if err != nil {
		return fmt.Errorf("treeHead: %w", err)
	}
	if len(a.Consistency) > maxProof {
		return fmt.Errorf("consistency has %d hashes, more than %d", len(a.Consistency), maxProof)
	}
	raw := make([][]byte, len(a.Consistency))
	for i, h := range a.Consistency {
		if raw[i], err = decode(h); err != nil {
			return fmt.Errorf("consistency[%d]: %w", i, err)
		}
	}
	empty := rfc6962.DefaultHasher.EmptyRoot()
	if a.TreeHead.Size == 0 && string(cur) != string(empty) {
		return errors.New("a size-0 treeHead must carry the empty root")
	}
	if a.Previous == nil {
		if len(a.Consistency) != 0 {
			return errors.New("consistency without a previous head")
		}
		return nil
	}
	prev, err := decode(a.Previous.Root)
	if err != nil {
		return fmt.Errorf("previous: %w", err)
	}
	if a.Previous.Size == 0 && string(prev) != string(empty) {
		return errors.New("a size-0 previous head must carry the empty root")
	}
	if err := proof.VerifyConsistency(rfc6962.DefaultHasher, a.Previous.Size, a.TreeHead.Size, raw, prev, cur); err != nil {
		return fmt.Errorf("consistency from previous to treeHead does not verify: %w", err)
	}
	return nil
}

func (a *Attestor) checkSegment() error {
	g := a.Segment
	if g == nil {
		return nil
	}
	// The segment ends at the head; it starts where the platform last
	// acknowledged the epoch's records, which may be before previous (an
	// upload that failed is sent again in a later segment) or after it (a
	// push's previous is the platform's admitted head).
	switch {
	case !hex64RE.MatchString(g.SHA256):
		return errors.New("segment sha256 is not 64 lowercase hex")
	case g.To != a.TreeHead.Size || g.From >= g.To:
		return fmt.Errorf("segment [%d, %d) is not a non-empty range ending at treeHead size %d", g.From, g.To, a.TreeHead.Size)
	case a.Previous != nil && a.Previous.Size == a.TreeHead.Size:
		return errors.New("segment on a checkpoint whose head did not grow since previous")
	case g.Bytes <= 0:
		return errors.New("segment bytes is not positive")
	}
	return nil
}

func decode(s string) ([]byte, error) {
	if !hex64RE.MatchString(s) {
		return nil, fmt.Errorf("%q is not 64 lowercase hex", s)
	}
	return hex.DecodeString(s)
}
