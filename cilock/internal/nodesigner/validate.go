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

package nodesigner

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/canonicaljson"
)

// MaxSubjects bounds a statement's subject list. A guess, per
// alps2-node-signer.md section 4.2 step 7: measure the largest collection
// our own gate produces and set it at four times that.
const MaxSubjects = 10000

// PredicateTypes is the closed list of what the node signs: collections and
// the file inventories a compact collection detaches, each naming this
// launch's receipt; never a policy, VSA, receipt, registration or provenance.
var PredicateTypes = []string{attestation.CollectionType, attestation.CollectionTypeV02, fileinventory.Type}

// inventoryStatementBytes is the ceiling on a file-inventory statement. An
// inventory is a companion (attestation.CompanionExporter): the local path
// exempts it from the collection cap and holds it to its own kind's ceiling,
// fileinventory.MaxBytes on the predicate, and the node holds it to the same
// number carried through the statement framing. A package variable (not a
// constant) ONLY so tests can cross it with kilobytes; production never
// assigns it.
var inventoryStatementBytes = fileinventory.MaxStatementBytes

// MaxRequestStatementBytes is the largest statement of any kind the node
// signs given its collection cap: what the request line must be able to
// carry, and nothing a collection may use.
func MaxRequestStatementBytes(collectionMax int) int {
	return max(collectionMax, inventoryStatementBytes)
}

// statementCeiling is the largest statement of predicateType the node signs:
// a collection under the node's configured cap, a file inventory under its
// own kind's ceiling. The type alone earns nothing: an inventory must also
// pass checkInventory, the shape the local path frames a companion in.
func statementCeiling(predicateType string, collectionMax int) (int, string) {
	if predicateType == fileinventory.Type {
		return inventoryStatementBytes, "file inventory"
	}
	return collectionMax, "collection"
}

// refuse is a failed check: a node-signer code and constant text plus values
// the node measured, never a string the agent sent.
func refuse(code, format string, args ...any) *nodeevidence.Refusal {
	return &nodeevidence.Refusal{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Validate runs section 4.2 steps 1 to 8 on the one decoded payload the node
// will sign. receiptGitoid is this launch's receipt gitoid, lowercase hex.
// It returns nil only when every check held.
func Validate(payloadType string, payload []byte, receiptGitoid string, maxBytes int) *nodeevidence.Refusal {
	if payloadType != intoto.PayloadType {
		return refuse(nodeevidence.RefuseSignerType, "payload type is not %s", intoto.PayloadType)
	}
	if limit := MaxRequestStatementBytes(maxBytes); len(payload) > limit {
		return refuse(nodeevidence.RefuseSignerOversize, "statement is %d bytes, over %d, the largest the node signs", len(payload), limit)
	}
	if err := canonicaljson.RejectAmbiguous(payload); err != nil {
		return refuse(nodeevidence.RefuseSignerRequest, "statement is ambiguous JSON")
	}
	m, err := exactMembers(payload, "_type", "subject", "predicateType", "predicate")
	if err != nil {
		return refuse(nodeevidence.RefuseSignerRequest, "statement is not exactly _type, subject, predicateType and predicate")
	}
	var typ, predicateType string
	var subjects []json.RawMessage
	if json.Unmarshal(m["_type"], &typ) != nil || typ != intoto.StatementTypeV1 {
		return refuse(nodeevidence.RefuseSignerRequest, "statement _type is not %s", intoto.StatementTypeV1)
	}
	if json.Unmarshal(m["predicateType"], &predicateType) != nil || !slices.Contains(PredicateTypes, predicateType) {
		return refuse(nodeevidence.RefuseSignerType, "predicate type is not a collection or a file inventory")
	}
	if limit, kind := statementCeiling(predicateType, maxBytes); len(payload) > limit {
		return refuse(nodeevidence.RefuseSignerOversize, "the %s statement is %d bytes, over its %d byte limit", kind, len(payload), limit)
	}
	if p := bytes.TrimSpace(m["predicate"]); len(p) == 0 || p[0] != '{' {
		return refuse(nodeevidence.RefuseSignerRequest, "predicate is not a JSON object")
	}
	if json.Unmarshal(m["subject"], &subjects) != nil {
		return refuse(nodeevidence.RefuseSignerRequest, "subject is not an array")
	}
	if r := checkSubjects(subjects, receiptGitoid); r != nil {
		return r
	}
	if predicateType == fileinventory.Type {
		return checkInventory(m["predicate"], subjects)
	}
	return nil
}

// checkInventory refuses a file-inventory statement the local path would not
// have framed. A companion is signed with its own subject only
// (attestation.CompanionExporter; workflow.companionFraming adds the launch
// receipt under the node): exactly the receipt and inventory:<kind>, whose
// digest is exactly {sha256: the predicate bytes' sha256}, and a predicate
// that decodes as an inventory of that kind. So the inventory ceiling buys an
// agent nothing a real companion would not carry: no parent subject a
// commit-keyed lookup would find, no collection under another name.
func checkInventory(predicate json.RawMessage, subjects []json.RawMessage) *nodeevidence.Refusal {
	if len(subjects) != 2 {
		return refuse(nodeevidence.RefuseSignerRequest, "a file inventory names %d subjects, want the launch receipt and its own", len(subjects))
	}
	sum := sha256.Sum256(predicate)
	want := hex.EncodeToString(sum[:])
	for _, raw := range subjects {
		name, digest, err := subject(raw)
		if err != nil || name == nodeevidence.SubjectLaunchReceipt {
			continue // checkSubjects has judged both
		}
		for _, kind := range []string{string(attestation.ProductRunType), string(attestation.MaterialRunType)} {
			if name != fileinventory.SubjectName(kind) {
				continue
			}
			if len(digest) != 1 || digest["sha256"] != want {
				return refuse(nodeevidence.RefuseSignerRequest, "a file inventory's own subject is not exactly {sha256: its predicate's digest}")
			}
			if _, err := fileinventory.Decode(predicate, kind); err != nil {
				return refuse(nodeevidence.RefuseSignerRequest, "the predicate is not a %s file inventory", kind)
			}
			return nil
		}
	}
	return refuse(nodeevidence.RefuseSignerRequest, "a file inventory's own subject is not %s or %s",
		fileinventory.SubjectName(string(attestation.ProductRunType)), fileinventory.SubjectName(string(attestation.MaterialRunType)))
}

// exactMembers decodes raw as one object whose member names are exactly
// names, compared byte for byte. A struct decode is not enough: encoding/json
// matches member names to fields case-insensitively, so "PredicateType"
// would fill predicateType for the node while a case-sensitive reader of the
// same signed bytes reads the real "predicateType". RejectAmbiguous has
// already refused a name repeated exactly.
func exactMembers(raw []byte, names ...string) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if len(m) != len(names) {
		return nil, errors.New("wrong members")
	}
	for _, n := range names {
		if _, ok := m[n]; !ok {
			return nil, errors.New("wrong members")
		}
	}
	return m, nil
}

// checkSubjects is section 4.2 steps 7 and 8: 1 to MaxSubjects well-formed
// subjects, exactly one of them the launch receipt, naming this launch's.
func checkSubjects(subjects []json.RawMessage, receiptGitoid string) *nodeevidence.Refusal {
	if len(subjects) == 0 || len(subjects) > MaxSubjects {
		return refuse(nodeevidence.RefuseSignerRequest, "statement has %d subjects, want 1 to %d", len(subjects), MaxSubjects)
	}
	receipts := 0
	for i, raw := range subjects {
		name, digest, err := subject(raw)
		if err != nil {
			return refuse(nodeevidence.RefuseSignerRequest, "subject %d: %v", i, err)
		}
		if name != nodeevidence.SubjectLaunchReceipt {
			continue
		}
		receipts++
		if len(digest) != 1 || digest[nodeevidence.LaunchReceiptDigest] != receiptGitoid {
			return refuse(nodeevidence.RefuseSignerBinding, "the %s subject is not exactly {%s: this launch's receipt}",
				nodeevidence.SubjectLaunchReceipt, nodeevidence.LaunchReceiptDigest)
		}
	}
	if receipts != 1 {
		return refuse(nodeevidence.RefuseSignerBinding, "statement names %d %s subjects, want exactly 1", receipts, nodeevidence.SubjectLaunchReceipt)
	}
	return nil
}

// subject decodes one subject: a non-empty name and a non-empty digest map
// of known algorithms with lowercase hex values.
func subject(raw json.RawMessage) (string, map[string]string, error) {
	var s struct {
		Name   string
		Digest map[string]string
	}
	m, err := exactMembers(raw, "name", "digest")
	if err != nil || json.Unmarshal(m["name"], &s.Name) != nil || json.Unmarshal(m["digest"], &s.Digest) != nil {
		return "", nil, errors.New("not exactly name and digest")
	}
	if s.Name == "" || len(s.Digest) == 0 {
		return "", nil, errors.New("empty name or digest")
	}
	if _, err := cryptoutil.NewDigestSet(s.Digest); err != nil {
		return "", nil, errors.New("unknown digest algorithm")
	}
	for _, v := range s.Digest {
		if !lowerHex(v) {
			return "", nil, errors.New("digest is not lowercase hex")
		}
	}
	return s.Name, s.Digest, nil
}

func lowerHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}
