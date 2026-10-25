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
	"crypto"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/invopop/jsonschema"
)

// PrivilegePredicateType is the node-signed statement that closes a launch
// observed by the macOS Endpoint Security observer
// (docs/design/planned/macos-es-observer.md section 6). The receipt is signed
// before the run, so a fact about the whole run cannot be in it. Subjects are
// SubjectSessionKey and SubjectNodeKey, as on the receipt it names. v2 added
// observer.signing, the signing class the node read from the running
// observer (macos-alps2-es-appattest.md section 5). v3 adds root_pid, the
// process the observer spawned, which B5 holds to session.job.agent_pid
// (the descent row, macos-es-observer.md section 13.3). v4 adds root_execs,
// the root's exec chain by cdhash, which B5 holds to session.job.agent_cdhash
// (the exec-chain row, V5-30).
const PrivilegePredicateType = "https://aflock.ai/attestations/launch-privilege/v4"

// PrivilegePredicateTypeV3 still decodes, as v3, with no exec chain: it can
// never pass the exec-chain row, so no v5 receipt is credited on it.
const PrivilegePredicateTypeV3 = "https://aflock.ai/attestations/launch-privilege/v3"

// PrivilegePredicateTypeV2 still decodes, as v2, with no root: it can never
// pass the descent row, so no v5 receipt is credited on it.
const PrivilegePredicateTypeV2 = "https://aflock.ai/attestations/launch-privilege/v2"

// PrivilegePredicateTypeV1 still verifies, as v1, and is read as
// ObserverSigningDevelopment: every v1 statement came from the one
// requirement v1's node knew, the Apple Development leaf.
const PrivilegePredicateTypeV1 = "https://aflock.ai/attestations/launch-privilege/v1"

// The observer's signing class: which code requirement the running observer
// satisfied. Only a Developer ID build is distributable; a development build
// runs only on Macs our ES development profile lists, so it shows the Mac is
// ours, not that a customer's Mac was observed.
const (
	ObserverSigningDevelopment = "development"
	ObserverSigningDeveloperID = "developer-id"
)

// ObserverDevelopmentSigned prefixes B5's refusal of a development observer
// under a policy that does not name development (contract A4a).
const ObserverDevelopmentSigned = "observer-development-signed"

// ProfileKindLaunchdSeatbelt is the darwin profile kind
// (cilockd-node-everywhere.md section 5), carried only by a
// launch-boundary/v5 receipt (ProfileSeatbelt).
const ProfileKindLaunchdSeatbelt = "launchd-seatbelt"

// MaxPrivilegeChanges caps LaunchPrivilege.Changes; ChangesOmitted counts the rest.
const MaxPrivilegeChanges = 64

// MaxRootExecs caps LaunchPrivilege.RootExecs; RootExecsOmitted counts the
// rest. The observer keeps the same bound (cilock-esobs MAX_ROOT_EXECS).
const MaxRootExecs = 16

// MaxBoxExecChain is the longest exec chain an honest box's root has: the
// shim's own posix_spawn if ES reports it, sandbox-exec, the shim resumed
// under the profile, and the agent (macos-es-observer.md section 13.3, 5e
// part 3). Without the spawn row it is one shorter.
const MaxBoxExecChain = 4

// ObserverClientDescendants is the one ES client form v1 knows:
// es_new_descendants_client, which the kernel scopes to the box's subtree.
const ObserverClientDescendants = "descendants"

// LaunchPrivilege is launch-privilege/v2. When Status is not observed nothing
// was read: every count is 0 and Changes is []. Schema() enforces both shapes.
// No member carries a path or a command: those are agent-chosen bytes (ED5).
type LaunchPrivilege struct {
	LaunchID         string            `json:"launch_id" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	ReceiptGitoid    string            `json:"receipt_gitoid" jsonschema:"pattern=^gitoid:blob:sha256:[0-9a-f]{64}$"`
	Status           string            `json:"status" jsonschema:"enum=observed,enum=unavailable,enum=failed"`
	Observer         PrivilegeObserver `json:"observer"`
	Events           PrivilegeEvents   `json:"events"`
	Seq              PrivilegeSeq      `json:"seq"`
	Outlived         uint64            `json:"outlived" jsonschema:"minimum=0"`
	LiveOverflow     bool              `json:"live_overflow"`
	PrivilegeChanges uint64            `json:"privilege_changes" jsonschema:"minimum=0"`
	Changes          []PrivilegeChange `json:"changes" jsonschema:"maxItems=64"`
	ChangesOmitted   uint64            `json:"changes_omitted" jsonschema:"minimum=0"`
	// RootPID is the process the observer spawned (its report's root_pid):
	// the shim, which execs the agent in place, so on an honest box it is
	// session.job.agent_pid. The observer is the job's pid, so equality is
	// the ES-observed descent of the agent from the job. 0 when not observed.
	RootPID int64 `json:"root_pid" jsonschema:"minimum=0"`
	// RootExecs is the root's exec chain, in order, as the observer saw
	// each NOTIFY_EXEC of root_pid: at most MaxRootExecs rows, and
	// RootExecsOmitted counts the rest. Empty when not observed.
	RootExecs        []PrivilegeExec `json:"root_execs" jsonschema:"maxItems=16"`
	RootExecsOmitted uint64          `json:"root_execs_omitted" jsonschema:"minimum=0"`
}

// PrivilegeExec is one exec of the root: the pid and pidversion after it,
// the new image's cdhash (ES reports zeros for an unsigned image) and its
// codesigning flags.
type PrivilegeExec struct {
	PID        int64  `json:"pid" jsonschema:"minimum=1"`
	PIDVersion uint32 `json:"pidversion" jsonschema:"minimum=0"`
	CDHash     string `json:"cdhash" jsonschema:"pattern=^[0-9a-f]{40}$"`
	CSFlags    uint32 `json:"cs_flags" jsonschema:"minimum=0"`
}

// PrivilegeObserver names the observer the node checked. CDHash and Signing
// are read from the running observer by the node, never from its report.
type PrivilegeObserver struct {
	Client  string `json:"client" jsonschema:"enum=descendants"`
	Version string `json:"version" jsonschema:"pattern=^([0-9]+\\.[0-9]+\\.[0-9]+)?$"`
	CDHash  string `json:"cdhash" jsonschema:"pattern=^([0-9a-f]{40})?$"`
	Signing string `json:"signing" jsonschema:"pattern=^(development|developer-id)?$"`
}

// PrivilegeEvents are exact counts of the messages the observer handled.
// Total also counts messages of no listed kind.
type PrivilegeEvents struct {
	Total uint64 `json:"total" jsonschema:"minimum=0"`
	Exec  uint64 `json:"exec" jsonschema:"minimum=0"`
	Fork  uint64 `json:"fork" jsonschema:"minimum=0"`
	Exit  uint64 `json:"exit" jsonschema:"minimum=0"`
	SetID uint64 `json:"setid" jsonschema:"minimum=0"`
	Sudo  uint64 `json:"sudo" jsonschema:"minimum=0"`
	Su    uint64 `json:"su" jsonschema:"minimum=0"`
}

// PrivilegeSeq is the loss accounting: ES global sequence numbers must start
// at 0 and run without a gap.
type PrivilegeSeq struct {
	FirstGlobal       uint64 `json:"first_global" jsonschema:"minimum=0"`
	Dropped           uint64 `json:"dropped" jsonschema:"minimum=0"`
	Gaps              uint64 `json:"gaps" jsonschema:"minimum=0"`
	MinMessageVersion uint64 `json:"min_message_version" jsonschema:"minimum=0"`
}

// PrivilegeChange is one change: a process whose audit-token ids left the
// baseline (creds), an exec whose target's did (exec), or a successful su or
// sudo. The ids are the token's after the change.
type PrivilegeChange struct {
	Kind       string `json:"kind" jsonschema:"enum=exec,enum=creds,enum=su,enum=sudo"`
	PID        int64  `json:"pid" jsonschema:"minimum=1"`
	PIDVersion uint32 `json:"pidversion" jsonschema:"minimum=0"`
	RUID       uint32 `json:"ruid" jsonschema:"minimum=0"`
	EUID       uint32 `json:"euid" jsonschema:"minimum=0"`
	RGID       uint32 `json:"rgid" jsonschema:"minimum=0"`
	EGID       uint32 `json:"egid" jsonschema:"minimum=0"`
}

// PrivilegeSchema is the JSON Schema of launch-privilege/v4.
func PrivilegeSchema() *jsonschema.Schema { return jsonschema.Reflect(&LaunchPrivilege{}) }

// JSONSchemaExtend makes the statement conditional on status, like
// LaunchEgress: an observed statement names the observer it checked, and any
// other carries zero counts and no rows, so a producer cannot claim to have
// observed what it never read.
func (LaunchPrivilege) JSONSchemaExtend(s *jsonschema.Schema) {
	none := uint64(0)
	zero := func(names ...string) *jsonschema.Schema {
		ms := make([]member, 0, len(names))
		for _, n := range names {
			ms = append(ms, member{n, &jsonschema.Schema{Const: 0}})
		}
		return obj(ms...)
	}
	s.If = obj(member{statusMember, &jsonschema.Schema{Const: StatusObserved}})
	s.If.Required = []string{statusMember}
	one := uint64(1)
	s.Then = obj(member{"observer", obj(
		member{"version", &jsonschema.Schema{MinLength: &one}},
		member{"cdhash", &jsonschema.Schema{MinLength: &one}},
		member{"signing", &jsonschema.Schema{MinLength: &one}})},
		member{"root_pid", &jsonschema.Schema{Minimum: json.Number("1")}})
	s.Else = obj(
		member{"events", zero("total", "exec", "fork", "exit", "setid", "sudo", "su")},
		member{"seq", zero("first_global", "dropped", "gaps", "min_message_version")},
		member{"outlived", &jsonschema.Schema{Const: 0}},
		member{"live_overflow", &jsonschema.Schema{Const: false}},
		member{"privilege_changes", &jsonschema.Schema{Const: 0}},
		member{"changes_omitted", &jsonschema.Schema{Const: 0}},
		member{"changes", &jsonschema.Schema{MaxItems: &none}},
		member{"root_pid", &jsonschema.Schema{Const: 0}},
		member{"root_execs", &jsonschema.Schema{MaxItems: &none}},
		member{"root_execs_omitted", &jsonschema.Schema{Const: 0}})
}

var (
	cdhashRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
)

// PrivilegeFailures is every reason lp does not show an observed run with no
// privilege change, each naming its field. Empty means it does. It reads only
// the predicate: B5 binds it to the receipt and the node key first. A
// producer tests what it signs against this, not its own idea of it.
func PrivilegeFailures(lp LaunchPrivilege) []string {
	var f failures
	if lp.Status != StatusObserved {
		f.add(CheckReadback, "launch-privilege status is %q, want observed", lp.Status)
	} else {
		privilegeStream(&f, lp)
		privilegeSigning(&f, lp)
		privilegeChanges(&f, lp)
	}
	out := make([]string, 0, len(f))
	for _, x := range f {
		out = append(out, x.Reason)
	}
	return out
}

// privilegeStream: the named observer saw the whole run and lost nothing.
func privilegeStream(f *failures, lp LaunchPrivilege) {
	// The schema's observed-branch constraints, applied here because the
	// verifier decodes without a schema validator (Codex on #14789).
	if o := lp.Observer; o.Client != ObserverClientDescendants || !cdhashRe.MatchString(o.CDHash) || !versionRe.MatchString(o.Version) {
		f.add(CheckReadback, "observer is client %q version %q cdhash %q, want a descendants client, an x.y.z version and the cdhash the node read", o.Client, o.Version, o.CDHash)
	}
	if s := lp.Seq; s.FirstGlobal != 0 || s.Dropped != 0 || s.Gaps != 0 {
		f.add(CheckReadback, "events were lost: seq.first_global %d, seq.dropped %d, seq.gaps %d, want 0", s.FirstGlobal, s.Dropped, s.Gaps)
	}
	if lp.Seq.MinMessageVersion < 4 {
		f.add(CheckReadback, "seq.min_message_version %d: below 4 no message carries a global sequence number", lp.Seq.MinMessageVersion)
	}
	e := lp.Events
	if e.Exec == 0 || e.Fork == 0 {
		f.add(CheckReadback, "empty stream: events.exec %d, events.fork %d, want both above 0", e.Exec, e.Fork)
	}
	// Subtract, never add: a huge count would wrap a sum to match.
	rest := e.Total
	for _, n := range []uint64{e.Exec, e.Fork, e.Exit, e.SetID, e.Sudo, e.Su} {
		if n > rest {
			f.add(CheckReadback, "events.total %d is less than the counts it holds", e.Total)
			break
		}
		rest -= n
	}
	if lp.RootPID < 1 {
		f.add(CheckReadback, "root_pid %d: an observed run names the process the observer spawned", lp.RootPID)
	}
	if lp.Outlived != 0 || lp.LiveOverflow {
		f.add(CheckReadback, "outlived %d, live_overflow %t: a process outlived the run", lp.Outlived, lp.LiveOverflow)
	}
	privilegeExecs(f, lp)
}

// privilegeExecs: every chain row is an exec of root_pid naming a cdhash, at
// most MaxRootExecs of them, and the rows plus the omitted count are within
// events.exec (the observer's own bounds, esobserver.Parse).
func privilegeExecs(f *failures, lp LaunchPrivilege) {
	n := uint64(len(lp.RootExecs))
	if len(lp.RootExecs) > MaxRootExecs || lp.RootExecsOmitted > lp.Events.Exec || n > lp.Events.Exec-lp.RootExecsOmitted {
		f.add(CheckReadback, "%d root_execs rows plus root_execs_omitted %d, want at most %d rows and no more than events.exec %d", len(lp.RootExecs), lp.RootExecsOmitted, MaxRootExecs, lp.Events.Exec)
	}
	for i, x := range lp.RootExecs {
		if x.PID != lp.RootPID || !cdhashRe.MatchString(x.CDHash) {
			f.add(CheckReadback, "root_execs[%d] is pid %d cdhash %q, want root_pid %d and 40 lowercase hex", i, x.PID, x.CDHash, lp.RootPID)
		}
	}
}

// privilegeSigning: the observer's signing class is one the node can read.
// Whether a policy credits it is B5's (checkObserverSigning).
func privilegeSigning(f *failures, lp LaunchPrivilege) {
	if s := lp.Observer.Signing; s != ObserverSigningDevelopment && s != ObserverSigningDeveloperID {
		f.add(CheckReadback, "observer signing %q, want %s or %s, the requirement the node saw the running observer satisfy", s, ObserverSigningDeveloperID, ObserverSigningDevelopment)
	}
}

// privilegeChanges: none, and the rows and the omitted count add up to it.
func privilegeChanges(f *failures, lp LaunchPrivilege) {
	if lp.PrivilegeChanges != 0 {
		f.add(CheckReadback, "privilege_changes %d, want 0", lp.PrivilegeChanges)
	}
	if n := uint64(len(lp.Changes)); len(lp.Changes) > MaxPrivilegeChanges || n > lp.PrivilegeChanges || lp.PrivilegeChanges-n != lp.ChangesOmitted {
		f.add(CheckReadback, "%d change rows plus changes_omitted %d is not privilege_changes %d", len(lp.Changes), lp.ChangesOmitted, lp.PrivilegeChanges)
	}
}

// decodePrivilege reads a v4 predicate exactly: an unknown member, or a
// missing or null one at any depth, is refused. In Go a missing count
// decodes as 0, which reads as "nothing dropped, nothing changed".
func decodePrivilege(raw json.RawMessage) (LaunchPrivilege, error) {
	var lp LaunchPrivilege
	err := decodeExact(raw, &lp)
	return lp, err
}

// launchPrivilegeV3 is launch-privilege/v3 exactly: v4 without the exec
// chain. It is only ever decoded, never produced.
type launchPrivilegeV3 struct {
	LaunchID         string            `json:"launch_id"`
	ReceiptGitoid    string            `json:"receipt_gitoid"`
	Status           string            `json:"status"`
	Observer         PrivilegeObserver `json:"observer"`
	Events           PrivilegeEvents   `json:"events"`
	Seq              PrivilegeSeq      `json:"seq"`
	Outlived         uint64            `json:"outlived"`
	LiveOverflow     bool              `json:"live_overflow"`
	PrivilegeChanges uint64            `json:"privilege_changes"`
	Changes          []PrivilegeChange `json:"changes"`
	ChangesOmitted   uint64            `json:"changes_omitted"`
	RootPID          int64             `json:"root_pid"`
}

// decodePrivilegeV3 reads a v3 predicate exactly, as v3, so a v3 statement
// that carries an exec chain is refused, never read as the chain it names.
func decodePrivilegeV3(raw json.RawMessage) (LaunchPrivilege, error) {
	var v3 launchPrivilegeV3
	if err := decodeExact(raw, &v3); err != nil {
		return LaunchPrivilege{}, err
	}
	return LaunchPrivilege{
		LaunchID: v3.LaunchID, ReceiptGitoid: v3.ReceiptGitoid, Status: v3.Status, Observer: v3.Observer,
		Events: v3.Events, Seq: v3.Seq, Outlived: v3.Outlived, LiveOverflow: v3.LiveOverflow,
		PrivilegeChanges: v3.PrivilegeChanges, Changes: v3.Changes, ChangesOmitted: v3.ChangesOmitted, RootPID: v3.RootPID,
	}, nil
}

// launchPrivilegeV2 is launch-privilege/v2 exactly: v3 without root_pid.
// It is only ever decoded, never produced.
type launchPrivilegeV2 struct {
	LaunchID         string            `json:"launch_id"`
	ReceiptGitoid    string            `json:"receipt_gitoid"`
	Status           string            `json:"status"`
	Observer         PrivilegeObserver `json:"observer"`
	Events           PrivilegeEvents   `json:"events"`
	Seq              PrivilegeSeq      `json:"seq"`
	Outlived         uint64            `json:"outlived"`
	LiveOverflow     bool              `json:"live_overflow"`
	PrivilegeChanges uint64            `json:"privilege_changes"`
	Changes          []PrivilegeChange `json:"changes"`
	ChangesOmitted   uint64            `json:"changes_omitted"`
}

// decodePrivilegeV2 reads a v2 predicate exactly, as v2, so a v2 statement
// that carries root_pid is refused, never read as the root it names.
func decodePrivilegeV2(raw json.RawMessage) (LaunchPrivilege, error) {
	var v2 launchPrivilegeV2
	if err := decodeExact(raw, &v2); err != nil {
		return LaunchPrivilege{}, err
	}
	return LaunchPrivilege{
		LaunchID: v2.LaunchID, ReceiptGitoid: v2.ReceiptGitoid, Status: v2.Status, Observer: v2.Observer,
		Events: v2.Events, Seq: v2.Seq, Outlived: v2.Outlived, LiveOverflow: v2.LiveOverflow,
		PrivilegeChanges: v2.PrivilegeChanges, Changes: v2.Changes, ChangesOmitted: v2.ChangesOmitted,
	}, nil
}

// launchPrivilegeV1 is launch-privilege/v1 exactly: v2 without
// observer.signing. It is only ever decoded, never produced.
type launchPrivilegeV1 struct {
	LaunchID         string              `json:"launch_id"`
	ReceiptGitoid    string              `json:"receipt_gitoid"`
	Status           string              `json:"status"`
	Observer         privilegeObserverV1 `json:"observer"`
	Events           PrivilegeEvents     `json:"events"`
	Seq              PrivilegeSeq        `json:"seq"`
	Outlived         uint64              `json:"outlived"`
	LiveOverflow     bool                `json:"live_overflow"`
	PrivilegeChanges uint64              `json:"privilege_changes"`
	Changes          []PrivilegeChange   `json:"changes"`
	ChangesOmitted   uint64              `json:"changes_omitted"`
}

type privilegeObserverV1 struct {
	Client  string `json:"client"`
	Version string `json:"version"`
	CDHash  string `json:"cdhash"`
}

// decodePrivilegeV1 reads a v1 predicate exactly, as v1, so a v1 statement
// that carries a signing member is refused, never read as the class it
// names. Its observer is development: v1's node checked only that leaf.
func decodePrivilegeV1(raw json.RawMessage) (LaunchPrivilege, error) {
	var v1 launchPrivilegeV1
	if err := decodeExact(raw, &v1); err != nil {
		return LaunchPrivilege{}, err
	}
	o := v1.Observer
	return LaunchPrivilege{
		LaunchID: v1.LaunchID, ReceiptGitoid: v1.ReceiptGitoid, Status: v1.Status,
		Observer: PrivilegeObserver{Client: o.Client, Version: o.Version, CDHash: o.CDHash, Signing: ObserverSigningDevelopment},
		Events:   v1.Events, Seq: v1.Seq, Outlived: v1.Outlived, LiveOverflow: v1.LiveOverflow,
		PrivilegeChanges: v1.PrivilegeChanges, Changes: v1.Changes, ChangesOmitted: v1.ChangesOmitted,
	}, nil
}

func decodeExact(raw json.RawMessage, v any) error {
	if err := requireAll(raw, reflect.TypeOf(v).Elem(), "predicate"); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

func requireAll(raw json.RawMessage, t reflect.Type, at string) error {
	switch {
	case t == reflect.TypeOf(json.RawMessage{}):
		return nil // decoded on its own, by its own type
	case t == reflect.TypeOf(time.Time{}):
		return nil // a JSON string; its decoder checks it
	case t.Kind() == reflect.Pointer:
		return requireAll(raw, t.Elem(), at)
	case t.Kind() == reflect.Struct:
		return requireMembers(raw, t, at)
	case t.Kind() == reflect.Map:
		_, err := members(raw, at)
		return err
	case t.Kind() == reflect.Slice:
		var xs []json.RawMessage
		if err := json.Unmarshal(raw, &xs); err != nil || xs == nil {
			return fmt.Errorf("%s is not an array", at)
		}
		for i, x := range xs {
			if err := requireAll(x, t.Elem(), fmt.Sprintf("%s[%d]", at, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// requireMembers is requireAll for one object of struct type t. Every member
// name must be one of t's JSON names exactly: encoding/json matches names
// without regard to case and keeps the last of several, so "dropped":1,
// "DROPPED":0 would decode as 0 dropped while another parser reads 1.
func requireMembers(raw json.RawMessage, t reflect.Type, at string) error {
	m, err := members(raw, at)
	if err != nil {
		return err
	}
	fields := make(map[string]reflect.Type, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		fields[name] = t.Field(i).Type
	}
	for name := range m {
		if _, ok := fields[name]; !ok {
			return fmt.Errorf("%s has member %q, which is not one of its names exactly", at, name)
		}
	}
	for name, ft := range fields {
		v, ok := m[name]
		null := bytes.Equal(bytes.TrimSpace(v), []byte("null"))
		if !ok || (null && ft.Kind() != reflect.Pointer) {
			return fmt.Errorf("%s.%s is missing or null", at, name)
		}
		if null {
			continue // only a pointer member may be null: launch.ended_at
		}
		if err := requireAll(v, ft, at+"."+name); err != nil {
			return err
		}
	}
	return nil
}

// members reads one JSON object's members, refusing a name that appears twice.
func members(raw json.RawMessage, at string) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("%s is not an object", at)
	}
	m := map[string]json.RawMessage{}
	for d.More() {
		tok, err := d.Token()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		name, _ := tok.(string)
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, fmt.Errorf("%s.%s: %w", at, name, err)
		}
		if _, dup := m[name]; dup {
			return nil, fmt.Errorf("%s has member %q twice", at, name)
		}
		m[name] = v
	}
	return m, nil
}

// checkDescent is the row "agent pid not under the job" (V5-25,
// macos-es-observer.md section 13.3): the job's process is the observer,
// which spawned root_pid, so the agent must be that process. v1 and v2 name
// no root and never pass.
func checkDescent(f *failures, lp LaunchPrivilege, rc receipt) {
	if rc.Darwin == nil {
		return
	}
	if a := rc.Darwin.Session.Job.AgentPID; a < 1 || lp.RootPID != int64(a) {
		f.add(CheckReadback, "agent pid not under the job: session.job.agent_pid %d is not root_pid %d, the process the observer spawned", a, lp.RootPID)
	}
}

// checkExecChain is the row "the agent ran last, after the launcher"
// (V5-30, macos-es-observer.md section 13.3). The root's exec chain must be
// whole (root_execs_omitted 0) and exactly the box's launcher then the agent:
// sandbox-exec, the shim resumed under the profile, agent_cdhash; or the same
// after a row for the shim's own posix_spawn, if ES reports one. Each
// launcher row must be a published image (PublishedSandboxExecCDHashes,
// PublishedShimCDHashes), so an interposer that execs the real agent after
// changing its environment, descriptors or profile is never credited.
// Nothing may run on that pid after the agent. A malformed agent_cdhash is
// V5-29's alone; v1 to v3 carry no chain and never pass.
func checkExecChain(f *failures, lp LaunchPrivilege, rc receipt, p Policy) {
	if rc.Darwin == nil {
		return
	}
	want := rc.Darwin.Session.Job.AgentCDHash
	if !cdhashRe.MatchString(want) {
		return
	}
	if lp.RootExecsOmitted != 0 {
		f.add(CheckReadback, "the root's exec chain omits %d rows, want it whole", lp.RootExecsOmitted)
		return
	}
	x := lp.RootExecs
	if len(x) == MaxBoxExecChain {
		if !slices.Contains(p.PublishedShimCDHashes, x[0].CDHash) {
			f.add(CheckReadback, "the root's exec chain starts with %s, which is not a published shim image", x[0].CDHash)
		}
		x = x[1:]
	}
	if len(x) != MaxBoxExecChain-1 {
		f.add(CheckReadback, "the root's exec chain is %d rows, want sandbox-exec, the shim and the agent, after the shim's spawn row if ES reports one", len(lp.RootExecs))
		return
	}
	if !slices.Contains(p.PublishedSandboxExecCDHashes, x[0].CDHash) {
		f.add(CheckReadback, "the root's exec chain runs %s where sandbox-exec belongs, which is not a published sandbox-exec image", x[0].CDHash)
	}
	if !slices.Contains(p.PublishedShimCDHashes, x[1].CDHash) {
		f.add(CheckReadback, "the root's exec chain runs %s where the shim belongs, which is not a published shim image", x[1].CDHash)
	}
	if x[2].CDHash != want {
		f.add(CheckReadback, "the root's exec chain does not end in agent_cdhash %s: the agent pid did not run the image the receipt names last", want)
	}
}

// checkPrivilege (B5 on a launchd-seatbelt profile, in place of the
// no_new_privs row): exactly one launch-privilege statement (v4, v3, v2,
// or v1 read as a development observer) for this launch, signed by the receipt's node
// key, naming this receipt and its session, showing an observed run with no
// privilege change by an observer whose signing class the policy credits.
// No statement is a failure, never "observed, none".
func checkPrivilege(f *failures, in Inputs, rc receipt, key *ecdsa.PublicKey, p Policy) {
	if len(in.Privilege) != 1 {
		f.add(CheckReadback, "%d launch-privilege statements for this launch, want exactly one: without it no privilege change was observed", len(in.Privilege))
		return
	}
	lp, subj, err := openPrivilege(in.Privilege[0], key)
	if err != nil {
		f.add(CheckReadback, "the launch-privilege statement is not credited: %v", err)
		return
	}
	for _, name := range []string{SubjectNodeKey, SubjectSessionKey} {
		if want := rc.Subjects[name]; !isHex64(want) || subj[name] != want {
			f.add(CheckReadback, "the launch-privilege %s subject %q is not the receipt's %q", name, subj[name], want)
		}
	}
	if len(subj) != 2 {
		f.add(CheckReadback, "the launch-privilege statement names %d subjects, want node-key and session-key", len(subj))
	}
	if id := rc.Predicate.Launch.ID; id == "" || lp.LaunchID != id {
		f.add(CheckReadback, "the launch-privilege statement is for launch %q, the receipt for %q", lp.LaunchID, id)
	}
	if g := in.Receipt.Gitoid; !isHex64(g) || lp.ReceiptGitoid != gitoidPrefix+g {
		f.add(CheckReadback, "the launch-privilege statement names receipt %q, not this receipt %q", lp.ReceiptGitoid, g)
	}
	for _, why := range PrivilegeFailures(lp) {
		f.add(CheckReadback, "%s", why)
	}
	checkDescent(f, lp, rc)
	checkExecChain(f, lp, rc, p)
	checkObserverSigning(f, lp, p)
}

// checkObserverSigning (contract A4a): the policy credits the observer's
// signing class. Empty AcceptedObserverSigning means developer-id only, so a
// development observer earns ALPS 2 only under a policy that names it. A
// statement that is not observed names no class and has already failed.
func checkObserverSigning(f *failures, lp LaunchPrivilege, p Policy) {
	s := lp.Observer.Signing
	accepted := p.AcceptedObserverSigning
	if len(accepted) == 0 {
		accepted = []string{ObserverSigningDeveloperID}
	}
	switch {
	case lp.Status != StatusObserved || slices.Contains(accepted, s):
	case s == ObserverSigningDevelopment:
		f.add(CheckReadback, "%s: the observer was signed with an Apple Development certificate, which runs only on Macs our ES profile lists; this policy's accepted_observer_signing %q does not name %s", ObserverDevelopmentSigned, accepted, ObserverSigningDevelopment)
	default:
		f.add(CheckReadback, "observer signing %q is not in this policy's accepted_observer_signing %q", s, accepted)
	}
}

// privilegeDecoders are the launch-privilege versions B5 reads, by type.
var privilegeDecoders = map[string]func(json.RawMessage) (LaunchPrivilege, error){
	PrivilegePredicateType:   decodePrivilege,
	PrivilegePredicateTypeV3: decodePrivilegeV3,
	PrivilegePredicateTypeV2: decodePrivilegeV2,
	PrivilegePredicateTypeV1: decodePrivilegeV1,
}

// gitoidPrefix is the URI form of a receipt gitoid in receipt_gitoid.
const gitoidPrefix = "gitoid:blob:sha256:"

// openPrivilege verifies env under the node key, then reads the statement.
func openPrivilege(env dsse.Envelope, key *ecdsa.PublicKey) (LaunchPrivilege, map[string]string, error) {
	if key == nil {
		return LaunchPrivilege{}, nil, errors.New("the registration names no usable node key")
	}
	v := cryptoutil.NewECDSAVerifier(key, crypto.SHA256)
	if _, err := env.Verify(dsse.VerifyWithVerifiers(v)); err != nil {
		return LaunchPrivilege{}, nil, fmt.Errorf("it does not verify under the registered node key: %w", err)
	}
	// The statement is read as exactly as its predicate: a predicateType or
	// predicate spelled twice is two statements in one set of bytes.
	if err := requireAll(env.Payload, reflect.TypeOf(intoto.Statement{}), "statement"); err != nil {
		return LaunchPrivilege{}, nil, err
	}
	var st intoto.Statement
	err := json.Unmarshal(env.Payload, &st)
	decode := privilegeDecoders[st.PredicateType]
	if err != nil || env.PayloadType != intoto.PayloadType || !intoto.IsStatementType(st.Type) || decode == nil {
		return LaunchPrivilege{}, nil, fmt.Errorf("it is not a %s or %s statement (%s, %s, %v)", PrivilegePredicateType, PrivilegePredicateTypeV1, env.PayloadType, st.PredicateType, err)
	}
	subj := map[string]string{}
	for _, s := range st.Subject {
		if _, dup := subj[s.Name]; dup {
			return LaunchPrivilege{}, nil, fmt.Errorf("subject %q appears twice", s.Name)
		}
		subj[s.Name] = s.Digest["sha256"]
	}
	lp, err := decode(st.Predicate)
	if err != nil {
		return LaunchPrivilege{}, nil, fmt.Errorf("its predicate: %w", err)
	}
	return lp, subj, nil
}
