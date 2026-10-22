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
// SubjectSessionKey and SubjectNodeKey, as on the receipt it names.
const PrivilegePredicateType = "https://aflock.ai/attestations/launch-privilege/v1"

// ProfileKindLaunchdSeatbelt is the darwin profile kind
// (cilockd-node-everywhere.md section 5), carried only by a
// launch-boundary/v5 receipt (ProfileSeatbelt).
const ProfileKindLaunchdSeatbelt = "launchd-seatbelt"

// MaxPrivilegeChanges caps LaunchPrivilege.Changes; ChangesOmitted counts the rest.
const MaxPrivilegeChanges = 64

// ObserverClientDescendants is the one ES client form v1 knows:
// es_new_descendants_client, which the kernel scopes to the box's subtree.
const ObserverClientDescendants = "descendants"

// LaunchPrivilege is launch-privilege/v1. When Status is not observed nothing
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
}

// PrivilegeObserver names the observer the node checked. CDHash is read from
// the running observer by the node, never from its report.
type PrivilegeObserver struct {
	Client  string `json:"client" jsonschema:"enum=descendants"`
	Version string `json:"version" jsonschema:"pattern=^([0-9]+\\.[0-9]+\\.[0-9]+)?$"`
	CDHash  string `json:"cdhash" jsonschema:"pattern=^([0-9a-f]{40})?$"`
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

// PrivilegeSchema is the JSON Schema of launch-privilege/v1.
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
		member{"cdhash", &jsonschema.Schema{MinLength: &one}})})
	s.Else = obj(
		member{"events", zero("total", "exec", "fork", "exit", "setid", "sudo", "su")},
		member{"seq", zero("first_global", "dropped", "gaps", "min_message_version")},
		member{"outlived", &jsonschema.Schema{Const: 0}},
		member{"live_overflow", &jsonschema.Schema{Const: false}},
		member{"privilege_changes", &jsonschema.Schema{Const: 0}},
		member{"changes_omitted", &jsonschema.Schema{Const: 0}},
		member{"changes", &jsonschema.Schema{MaxItems: &none}})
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
	if lp.Outlived != 0 || lp.LiveOverflow {
		f.add(CheckReadback, "outlived %d, live_overflow %t: a process outlived the run", lp.Outlived, lp.LiveOverflow)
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

// decodePrivilege reads a predicate exactly: an unknown member, or a missing
// or null one at any depth, is refused. In Go a missing count decodes as 0,
// which reads as "nothing dropped, nothing changed".
func decodePrivilege(raw json.RawMessage) (LaunchPrivilege, error) {
	if err := requireAll(raw, reflect.TypeOf(LaunchPrivilege{}), "predicate"); err != nil {
		return LaunchPrivilege{}, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var lp LaunchPrivilege
	if err := d.Decode(&lp); err != nil {
		return LaunchPrivilege{}, err
	}
	return lp, nil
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

// checkPrivilege (B5 on a launchd-seatbelt profile, in place of the
// no_new_privs row): exactly one launch-privilege/v1 for this launch, signed
// by the receipt's node key, naming this receipt and its session, showing an
// observed run with no privilege change. No statement is a failure, never
// "observed, none".
func checkPrivilege(f *failures, in Inputs, rc receipt, key *ecdsa.PublicKey) {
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
	if err := json.Unmarshal(env.Payload, &st); err != nil || env.PayloadType != intoto.PayloadType ||
		!intoto.IsStatementType(st.Type) || st.PredicateType != PrivilegePredicateType {
		return LaunchPrivilege{}, nil, fmt.Errorf("it is not a %s statement (%s, %s, %v)", PrivilegePredicateType, env.PayloadType, st.PredicateType, err)
	}
	subj := map[string]string{}
	for _, s := range st.Subject {
		if _, dup := subj[s.Name]; dup {
			return LaunchPrivilege{}, nil, fmt.Errorf("subject %q appears twice", s.Name)
		}
		subj[s.Name] = s.Digest["sha256"]
	}
	lp, err := decodePrivilege(st.Predicate)
	if err != nil {
		return LaunchPrivilege{}, nil, fmt.Errorf("its predicate: %w", err)
	}
	return lp, subj, nil
}
