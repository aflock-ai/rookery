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

// Package agentsession records one checkpoint of a coding-agent session: it
// started, named its ticket, waited, dispatched work to another machine, got
// it back, claimed done, or ended.
//
// # What it is worth
//
// Every field is supplied by the agent's own harness hook and signed by the
// agent's principal, so the record is Observed (harness) at best and
// Declared at worst. It is evidence of what the session said about itself,
// dated by the timestamp authority. It is not proof that the session did any
// of it. The platform's work-trace verdict may read exactly one fact from it,
// whether a captured prompt named the ticket, and labels that fact
// Observed (harness) (docs/design/planned/agent-work-provenance.md, D-12).
//
// # What it deliberately does not do
//
// It implements attestation.Attestor and nothing else: no Subjecter,
// Materialer, Producer, BackReffer or Exporter. A subject would let an
// agent-chosen string decide which artifact the collection appears to be
// about, the hazard alps-evidence names. The type is in the "satisfies
// nothing" family (judge-api/pkg/pushpolicy agentObservationKeys and the edge
// twin), so no policy assertion can be met by it.
//
// It never records text: no prompt, no ticket body, no path. A prompt is a
// salted digest the caller computed; a ticket is a reference in the
// work-intent grammar.
//
// Unlike alps-evidence it refuses malformed input. A checkpoint is a
// deliberate call with required inputs, and a wrong one is better unsigned
// than signed. The hook that calls cilock fails open on the refusal.
package agentsession

import (
	_ "embed"
	"fmt"
	"regexp"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/invopop/jsonschema"
)

const (
	Name    = "agent-session"
	Type    = "https://aflock.ai/attestations/agent-session/v0.1"
	RunType = attestation.PreMaterialRunType

	// Caveat is emitted on every record.
	Caveat = "Supplied by the agent's own harness and signed by the agent's principal. " +
		"A record of what the session said about itself; observedAt is the local capture time, " +
		"and only a verified signature timestamp dates the record. Not proof that the session did any of it. " +
		"It satisfies no policy requirement by itself."

	maxInputs  = 16
	maxPrompts = 64
)

//go:embed detector.yaml
var detectorYAML []byte

// Attestor only. The assertion below is load-bearing and pinned by a test.
var _ attestation.Attestor = (*Attestor)(nil)

// Checkpoints is the closed set (design §5.1). An adapter maps vendor events
// onto these and never adds kinds.
var Checkpoints = []string{"start", "input-bound", "waiting", "resumed", "dispatch", "joined", "done-claimed", "end"}

// Tiers is how the session was captured (design §6a).
var Tiers = []string{"hooks", "plugin", "proxy", "launcher", "remote-node", "vendor-api", "mcp"}

// WaitingOn is what a waiting checkpoint waits for.
var WaitingOn = []string{"human", "ci", "parked", "machine"}

// Vias is where an input reference was read.
var Vias = []string{"prompt", "explicit", "branch"}

var (
	uuidRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hex64RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	adapterR = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	// The work-intent reference grammar (docs/design/planned/work-intent.md §3):
	// github:owner/repo#N, linear:KEY-N, jira:KEY-N, design:<repo path>@<blob sha>.
	refRE = regexp.MustCompile(`^(github:[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}#[1-9][0-9]{0,9}` +
		`|linear:[A-Z][A-Z0-9]{0,9}-[1-9][0-9]{0,9}` +
		`|jira:[A-Z][A-Z0-9_]{0,19}-[1-9][0-9]{0,9}` +
		`|design:docs/design/[A-Za-z0-9_./-]{1,200}\.md@[0-9a-f]{40})$`)
	jobRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// Input is one ticket or design doc the session named, and where.
type Input struct {
	Ref string `json:"ref"`
	Via string `json:"via" jsonschema:"enum=prompt,enum=explicit,enum=branch"`
}

// Session identifies the session. ID is cilock's own; Harness is the
// harness's session id exactly as alps-evidence records it; Parent is the
// session that spawned this one.
type Session struct {
	ID      string `json:"id"`
	Harness string `json:"harness,omitempty"`
	Parent  string `json:"parent,omitempty"`
}

// Capture is how the record was produced.
type Capture struct {
	Tier    string `json:"tier" jsonschema:"enum=hooks,enum=plugin,enum=proxy,enum=launcher,enum=remote-node,enum=vendor-api,enum=mcp"`
	Adapter string `json:"adapter"`
}

// Attestor's exported fields are the predicate.
type Attestor struct {
	Checkpoint    string    `json:"checkpoint" jsonschema:"enum=start,enum=input-bound,enum=waiting,enum=resumed,enum=dispatch,enum=joined,enum=done-claimed,enum=end"`
	Session       Session   `json:"session"`
	Capture       Capture   `json:"capture"`
	Inputs        []Input   `json:"inputs"`
	WaitingOn     string    `json:"waitingOn,omitempty" jsonschema:"enum=human,enum=ci,enum=parked,enum=machine"`
	Job           string    `json:"job,omitempty"`
	PromptDigests []string  `json:"promptDigests"`
	ObservedAt    time.Time `json:"observedAt"`
	Caveat        string    `json:"caveat"`

	cfgInputs  []string
	cfgPrompts []string
	now        func() time.Time
}

func New() *Attestor {
	return &Attestor{Inputs: []Input{}, PromptDigests: []string{}, Caveat: Caveat, now: time.Now}
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }
func (a *Attestor) Schema() *jsonschema.Schema   { return jsonschema.Reflect(a) }

func str(name, desc string, set func(*Attestor, string)) *registry.ConfigOption[attestation.Attestor, string] {
	return registry.StringConfigOption(name, desc, "",
		func(a attestation.Attestor, v string) (attestation.Attestor, error) {
			att, ok := a.(*Attestor)
			if !ok {
				return a, fmt.Errorf("unexpected attestor type: %T is not an agent-session attestor", a)
			}
			set(att, v)
			return att, nil
		})
}

func list(name, desc string, set func(*Attestor, []string)) *registry.ConfigOption[attestation.Attestor, []string] {
	return registry.StringArrayConfigOption(name, desc, nil,
		func(a attestation.Attestor, v []string) (attestation.Attestor, error) {
			att, ok := a.(*Attestor)
			if !ok {
				return a, fmt.Errorf("unexpected attestor type: %T is not an agent-session attestor", a)
			}
			set(att, v)
			return att, nil
		})
}

func init() {
	attestation.RegisterAttestation(Name, Type, RunType,
		func() attestation.Attestor { return New() },
		str("checkpoint", "One of start, input-bound, waiting, resumed, dispatch, joined, done-claimed, end. Required.",
			func(a *Attestor, v string) { a.Checkpoint = v }),
		str("session", "cilock's session id, a lowercase UUID. Required.", func(a *Attestor, v string) { a.Session.ID = v }),
		str("harness-session", "The harness's session id, a lowercase UUID.", func(a *Attestor, v string) { a.Session.Harness = v }),
		str("parent-session", "The spawning session's cilock id, a lowercase UUID.", func(a *Attestor, v string) { a.Session.Parent = v }),
		str("tier", "Capture tier: hooks, plugin, proxy, launcher, remote-node, vendor-api or mcp. Required.",
			func(a *Attestor, v string) { a.Capture.Tier = v }),
		str("adapter", "The adapter that produced the record, e.g. claude-code or codex. Required.",
			func(a *Attestor, v string) { a.Capture.Adapter = v }),
		list("input", "A named input as <via>=<ref>, via prompt, explicit or branch; ref github:o/r#N, linear:KEY-N, jira:KEY-N or design:<path>@<blob>. Repeatable.",
			func(a *Attestor, v []string) { a.cfgInputs = v }),
		str("waiting-on", "For a waiting checkpoint: human, ci, parked or machine.", func(a *Attestor, v string) { a.WaitingOn = v }),
		str("job", "For dispatch and joined: the dispatch id the node's launch receipt names.", func(a *Attestor, v string) { a.Job = v }),
		list("prompt-digest", "A salted SHA-256 of one human prompt, 64 lowercase hex. Never the text. Repeatable.",
			func(a *Attestor, v []string) { a.cfgPrompts = v }),
	)
	detection.Register(Name, detectorYAML)
}

func oneOf(v string, set []string) bool {
	for _, s := range set {
		if v == s {
			return true
		}
	}
	return false
}

// Attest validates the configured checkpoint and records it. It reads nothing
// from the machine: every value came from the caller.
func (a *Attestor) Attest(_ *attestation.AttestationContext) error {
	if err := a.build(); err != nil {
		return fmt.Errorf("agent-session: %w", err)
	}
	return nil
}

func (a *Attestor) build() error {
	if !oneOf(a.Checkpoint, Checkpoints) {
		return fmt.Errorf("checkpoint %q is not one of %v", a.Checkpoint, Checkpoints)
	}
	if !uuidRE.MatchString(a.Session.ID) {
		return fmt.Errorf("session id must be a lowercase UUID")
	}
	for name, id := range map[string]string{"harness-session": a.Session.Harness, "parent-session": a.Session.Parent} {
		if id != "" && !uuidRE.MatchString(id) {
			return fmt.Errorf("%s must be a lowercase UUID", name)
		}
	}
	if a.Session.Parent != "" && a.Session.Parent == a.Session.ID {
		return fmt.Errorf("a session cannot be its own parent")
	}
	if !oneOf(a.Capture.Tier, Tiers) {
		return fmt.Errorf("tier %q is not one of %v", a.Capture.Tier, Tiers)
	}
	if !adapterR.MatchString(a.Capture.Adapter) {
		return fmt.Errorf("adapter must match %s", adapterR)
	}
	if err := a.buildInputs(); err != nil {
		return err
	}
	switch {
	case a.Checkpoint == "waiting" && !oneOf(a.WaitingOn, WaitingOn):
		return fmt.Errorf("a waiting checkpoint needs --%s, one of %v", flag("waiting-on"), WaitingOn)
	case a.Checkpoint != "waiting" && a.WaitingOn != "":
		return fmt.Errorf("--%s is only for a waiting checkpoint", flag("waiting-on"))
	}
	hop := a.Checkpoint == "dispatch" || a.Checkpoint == "joined"
	switch {
	case hop && !jobRE.MatchString(a.Job):
		return fmt.Errorf("a %s checkpoint needs --%s matching %s", a.Checkpoint, flag("job"), jobRE)
	case !hop && a.Job != "":
		return fmt.Errorf("--%s is only for dispatch and joined", flag("job"))
	}
	if len(a.cfgPrompts) > maxPrompts {
		return fmt.Errorf("at most %d prompt digests, got %d", maxPrompts, len(a.cfgPrompts))
	}
	a.PromptDigests = []string{}
	for _, d := range a.cfgPrompts {
		if !hex64RE.MatchString(d) {
			return fmt.Errorf("a prompt digest must be 64 lowercase hex; prompt text is never recorded")
		}
		a.PromptDigests = append(a.PromptDigests, d)
	}
	a.Caveat = Caveat
	a.ObservedAt = a.now().UTC()
	return nil
}

func (a *Attestor) buildInputs() error {
	if len(a.cfgInputs) > maxInputs {
		return fmt.Errorf("at most %d inputs, got %d", maxInputs, len(a.cfgInputs))
	}
	a.Inputs = []Input{}
	seen := map[Input]bool{}
	for _, raw := range a.cfgInputs {
		via, ref, ok := cut(raw)
		if !ok || !oneOf(via, Vias) {
			return fmt.Errorf("an input is <via>=<ref> with via one of %v", Vias)
		}
		if !refRE.MatchString(ref) || hasDotDot(ref) {
			return fmt.Errorf("input ref is not a github, linear, jira or design reference in the work-intent grammar")
		}
		in := Input{Ref: ref, Via: via}
		if seen[in] {
			return fmt.Errorf("input %s=%s named twice", via, ref)
		}
		seen[in] = true
		a.Inputs = append(a.Inputs, in)
	}
	if a.Checkpoint == "input-bound" && len(a.Inputs) == 0 {
		return fmt.Errorf("an input-bound checkpoint names at least one --%s", flag("input"))
	}
	return nil
}

// hasDotDot reports a ".." path segment, which the grammar's character class
// would otherwise admit in a design path.
func hasDotDot(ref string) bool {
	seg := ""
	for i := 0; i <= len(ref); i++ {
		if i == len(ref) || ref[i] == '/' || ref[i] == ':' || ref[i] == '@' {
			if seg == ".." {
				return true
			}
			seg = ""
			continue
		}
		seg += string(ref[i])
	}
	return false
}

// flag is the CLI spelling of one of this attestor's options.
func flag(option string) string { return registry.AttestorFlagName(Name, option) }

func cut(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '=' {
			return s[:i], s[i+1:], true
		}
	}
	return "", "", false
}
