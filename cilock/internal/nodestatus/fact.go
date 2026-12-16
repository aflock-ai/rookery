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

// Package nodestatus is what `cilock node status` shows: every component of
// the ALPS 2 node on this host, each as a Fact read from the host at that
// moment (docs/design/planned/alps2-node-visibility.md §1, §2). A fact whose
// read failed is StateUnknown with the error in Why and carries no value from
// that read; StateAbsent is printed only when the read succeeded and found
// nothing. The human and JSON forms render the same []Fact.
package nodestatus

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// States. Each fact id uses the subset its means table names, plus unknown.
const (
	StateMatches = "matches"
	StateDiffers = "differs"
	StateUnsafe  = "unsafe"
	StateAbsent  = "absent"
	StateUnknown = "unknown"
	// The node socket's states.
	StateListening = "listening"
	StateStale     = "stale"
)

// Fact ids: the JSON "id" of each component, and the key of its sentences.
const (
	IDTemplate     = "template"
	IDPolkit       = "polkit"
	IDNodeSock     = "node_sock"
	IDTPM          = "tpm"
	IDEK           = "ek"
	IDNodeKey      = "node_key"
	IDRegistration = "registration"
)

// keySHA256 is the evidence key for a digest status computed or the TPM gave.
const keySHA256 = "sha256"

// Item is one value that was read, in the order it was read.
type Item struct{ Key, Value string }

// Fact is one component: its state, the evidence for it, what it means for
// the ALPS 2 claim, why it is unknown (only then), and a stock command that
// shows the same thing without cilock.
type Fact struct {
	ID       string
	State    string
	Evidence []Item
	Means    string
	Why      string
	Check    string
}

type factJSON struct {
	ID       string          `json:"id"`
	State    string          `json:"state"`
	Evidence json.RawMessage `json:"evidence,omitempty"`
	Means    string          `json:"means"`
	Why      string          `json:"why,omitempty"`
	Check    string          `json:"check,omitempty"`
}

// MarshalJSON writes evidence as an object whose members keep read order.
func (f Fact) MarshalJSON() ([]byte, error) {
	var ev bytes.Buffer
	if len(f.Evidence) > 0 {
		ev.WriteByte('{')
		for i, it := range f.Evidence {
			if i > 0 {
				ev.WriteByte(',')
			}
			k, _ := json.Marshal(it.Key)
			v, _ := json.Marshal(it.Value)
			ev.Write(k)
			ev.WriteByte(':')
			ev.Write(v)
		}
		ev.WriteByte('}')
	}
	return json.Marshal(factJSON{f.ID, f.State, ev.Bytes(), f.Means, f.Why, f.Check})
}

// unknownMeans is the one sentence for every unknown fact.
const unknownMeans = "This could not be read, so status cannot say whether it is in place. Nothing is assumed."

// means is the constant sentence per fact id and state: what that state does
// to the ALPS 2 claim. Values printed beside it are only the ones read.
var means = map[string]map[string]string{
	IDTemplate: {
		StateMatches: "The sandbox every agent runs in. It is the published template, so a verifier can credit launches from it (B4).",
		StateDiffers: "This is not the template this cilock installs. The node refuses launches from it, and a verifier would not credit them (B4).",
		StateUnsafe:  "Someone other than root can change this file, or it is not a plain file, so the sandbox it defines is not fixed.",
		StateAbsent:  "No sandbox template is installed, so no agent can be launched. Run cilock node install as root.",
	},
	IDPolkit: {
		StateMatches: "Lets cilockd start and stop cilock-agent@ units and nothing else. Without it the node cannot launch.",
		StateDiffers: "This rule is not the one cilock installs. It may grant the node more than starting agent units; run cilock node doctor.",
		StateUnsafe:  "Someone other than root can change this rule, so what the node may start is not fixed.",
		StateAbsent:  "The node has no permission to start agent units, so it cannot launch. Run cilock node install as root.",
	},
	IDTPM: {
		StatePresent: "A TPM 2.0 device answers here, so a key can be held in it. Whether the node key is, and with which attributes, is the node key line's answer.",
		StateAbsent:  "No TPM 2.0 device, so no key here can be TPM-held. A verifier will not accept this host as an observer (B3); its collections are credited ALPS 1 at most.",
	},
	IDEK: {
		StateRead: "This TPM's endorsement key fingerprint, read now. An owner approves it before enrollment; compare it as the line below says.",
	},
	IDNodeKey: {
		StateLoaded:     "Launch receipts are signed with this key. The TPM loaded it and reported these attributes; a verifier credits it only if it is registered (B2, B3).",
		StateAbsent:     "This host is not enrolled, so it cannot sign launch receipts. Run cilock node enroll.",
		StateLoadFailed: "This TPM refused to load the key in node.json, most often because it was made on another host or the TPM was cleared. Receipts cannot be signed.",
	},
	IDPlatform: {
		StateLive:    "The platform holds this registration live now: activated, unrevoked, inside its window, under an unrevoked EK approval.",
		StateRevoked: "The platform has revoked this registration or the EK approval under it, so receipts from this host fail B2. An owner re-approves the EK, then run cilock node setup.",
		StateExpired: "This registration's validity window has ended or not begun, so receipts from this host fail B2. Run cilock node setup to register again.",
		StatePending: "Registration was started on the platform and never finished. Run cilock node setup.",
		StateDiffers: "The platform's answer does not name the registration node.json records. Run cilock node setup.",
	},
	IDRegistration: {
		StateRecorded:   "What enroll recorded in node.json. This line has not asked the platform, so it does not say the registration is valid or unrevoked; the platform line does.",
		StateIncomplete: "Enroll made a key but did not finish registering it, so receipts it signs would fail B2. Run cilock node enroll again.",
		StateAbsent:     "No registration, so receipts from this host would fail B2.",
	},
	IDAgents: {
		StateEnabled: "Agents the node may launch, each in its own workspace. Launch one with cilock launch --user <agent>.",
		StateAbsent:  "No agent is enabled, so nothing can be launched. As root, run cilock node setup.",
	},
	IDPrincipal: {
		StateEnrolled: "The node's agent principal is enrolled; collections are signed as it. cilock agent status, as the node account, names it.",
		StateAbsent:   "No agent principal is enrolled, so node serve refuses to start. As root, run cilock node setup.",
		StateStale:    "Every credential in the node's agent store has expired, so collections cannot be signed. As root, run cilock node setup.",
		StateInvalid:  "The node's agent store does not decode as a credential cilock would load, so collections cannot be signed. As root, run cilock node setup.",
		StateUnsafe:   "The node's agent store is not a plain file (a symlink or a directory), so it is not taken as a credential.",
	},
	IDNodeSock: {
		StateListening: "Where cilock launch asks the node for a launch. The node records who asked and trusts nothing else they send.",
		StateStale:     "The socket file exists but nothing answers on it: node serve is not running behind it.",
		StateUnsafe:    "Something other than a socket is at this path, so cilock launch cannot reach the node.",
		StateAbsent:    "node serve has not created its socket, so no launch can be requested.",
	},
}

func describe(id, state string, ev []Item) Fact {
	return Fact{ID: id, State: state, Evidence: ev, Means: means[id][state]}
}

// unknown is a fact whose read failed: the error verbatim, the shared
// sentence, and only the evidence that was read before the failure.
func unknown(id string, err error, ev ...Item) Fact {
	return Fact{ID: id, State: StateUnknown, Evidence: ev, Means: unknownMeans, Why: err.Error()}
}

// Report is the --json document.
type Report struct {
	ReadAt    time.Time `json:"read_at"`
	ReadAsUID int       `json:"read_as_uid"`
	Unknown   int       `json:"unknown"`
	Facts     []Fact    `json:"facts"`
}

// CountUnknown is how many facts could not be read.
func CountUnknown(facts []Fact) int {
	n := 0
	for _, f := range facts {
		if f.State == StateUnknown {
			n++
		}
	}
	return n
}

// WriteJSON writes the report as one JSON document.
func WriteJSON(w io.Writer, facts []Fact, at time.Time, uid int) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(Report{ReadAt: at.UTC(), ReadAsUID: uid, Unknown: CountUnknown(facts), Facts: facts})
}

var labels = map[string]string{IDTemplate: "template unit", IDPolkit: "polkit rule", IDNodeSock: "node.sock",
	IDTPM: "tpm", IDEK: "ek sha256", IDNodeKey: "node key", IDRegistration: "registration", IDPlatform: itemPlatform,
	IDAgents: "agents", IDPrincipal: "principal"}

const indent = "                          "

// WriteHuman writes the report for a person: per fact a line of state and
// evidence, then what it means, why it is unknown, and the command to check.
func WriteHuman(w io.Writer, facts []Fact, at time.Time, uid int) error {
	return WriteHumanAs(w, facts, at, "uid "+strconv.Itoa(uid), verdict(facts))
}

// WriteHumanAs is WriteHuman for a host whose reader is not a uid (a Windows
// account) and whose last line is not the Linux launcher's verdict.
func WriteHumanAs(w io.Writer, facts []Fact, at time.Time, reader, last string) error {
	var b bytes.Buffer
	n := CountUnknown(facts)
	noun := "facts"
	if n == 1 {
		noun = "fact"
	}
	fmt.Fprintf(&b, "cilock node status   (read %s as %s; %d %s unknown)\n", at.UTC().Format("2006-01-02 15:04:05 UTC"), reader, n, noun)
	for _, f := range facts {
		label := labels[f.ID]
		if label == "" {
			label = f.ID
		}
		ev := make([]string, 0, len(f.Evidence))
		for _, it := range f.Evidence {
			ev = append(ev, it.Key+" "+it.Value)
		}
		fmt.Fprintf(&b, "\n%-14s %-10s %s\n", label, f.State, strings.Join(ev, ", "))
		fmt.Fprintf(&b, "%s%s\n", indent, f.Means)
		if f.Why != "" {
			fmt.Fprintf(&b, "%swhy: %s\n", indent, f.Why)
		}
		if f.Check != "" {
			fmt.Fprintf(&b, "%scheck: %s\n", indent, f.Check)
		}
	}
	fmt.Fprintf(&b, "\n%s\n", last)
	_, err := w.Write(b.Bytes())
	return err
}
