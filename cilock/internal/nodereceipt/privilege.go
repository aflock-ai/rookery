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
	"regexp"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

var (
	receiptGitoidRE = regexp.MustCompile(`^gitoid:blob:sha256:[0-9a-f]{64}$`)
	versionRE       = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	cdhashRE        = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// PrivilegeStatement returns the in-toto statement bytes of the
// launch-privilege/v2 statement that closes a launch, with the receipt's own
// two subjects: session-key (sessionPub, the key the receipt committed to)
// and node-key (nodePub). Sign it with Sign, under the key that signed the
// receipt. It refuses a statement the verifier could not bind to a receipt,
// and one whose shape the schema refuses, so the node never signs what it
// cannot stand behind. A statement that fails B5 is still signed: that is
// the answer.
func PrivilegeStatement(lp nodeevidence.LaunchPrivilege, sessionPub, nodePub crypto.PublicKey) ([]byte, error) {
	if err := checkPrivilege(lp); err != nil {
		return nil, err
	}
	if !isP256(sessionPub) || !isP256(nodePub) {
		return nil, errors.New("launch-privilege: session and node keys must be ECDSA P-256")
	}
	sessionSHA, err := nodeevidence.SPKIDigest(sessionPub)
	if err != nil {
		return nil, err
	}
	nodeSHA, err := nodeevidence.SPKIDigest(nodePub)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(lp)
	if err != nil {
		return nil, err
	}
	stmt, err := intoto.NewStatementV1(nodeevidence.PrivilegePredicateType, body, map[string]cryptoutil.DigestSet{
		nodeevidence.SubjectSessionKey: {cryptoutil.DigestValue{Hash: crypto.SHA256}: sessionSHA},
		nodeevidence.SubjectNodeKey:    {cryptoutil.DigestValue{Hash: crypto.SHA256}: nodeSHA},
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(stmt)
}

// checkPrivilege makes the schema's refusals the Go types do not already make.
func checkPrivilege(lp nodeevidence.LaunchPrivilege) error {
	if !uuidRE.MatchString(lp.LaunchID) || !receiptGitoidRE.MatchString(lp.ReceiptGitoid) {
		return fmt.Errorf("launch-privilege: launch id %q and receipt gitoid %q must name a launch and its receipt", lp.LaunchID, lp.ReceiptGitoid)
	}
	if lp.Observer.Client != nodeevidence.ObserverClientDescendants || lp.Changes == nil || len(lp.Changes) > nodeevidence.MaxPrivilegeChanges {
		return errors.New("launch-privilege: want a descendants client and between 0 and 64 change rows")
	}
	if err := checkPrivilegeStatus(lp); err != nil {
		return err
	}
	for _, c := range lp.Changes {
		switch c.Kind {
		case "exec", "creds", "su", "sudo":
		default:
			return fmt.Errorf("launch-privilege: change kind %q", c.Kind)
		}
		if c.PID < 1 {
			return fmt.Errorf("launch-privilege: change pid %d", c.PID)
		}
	}
	return nil
}

// checkPrivilegeStatus is the schema's status condition: an observed
// statement names its observer, and any other is blank.
func checkPrivilegeStatus(lp nodeevidence.LaunchPrivilege) error {
	switch lp.Status {
	case nodeevidence.StatusObserved:
		o := lp.Observer
		if !versionRE.MatchString(o.Version) || !cdhashRE.MatchString(o.CDHash) ||
			(o.Signing != nodeevidence.ObserverSigningDeveloperID && o.Signing != nodeevidence.ObserverSigningDevelopment) {
			return errors.New("launch-privilege: an observed statement names the observer's version, and the cdhash and signing class the node read")
		}
		return nil
	case nodeevidence.StatusUnavailable, nodeevidence.StatusFailed:
	default:
		return fmt.Errorf("launch-privilege: status %q", lp.Status)
	}
	blank := nodeevidence.LaunchPrivilege{LaunchID: lp.LaunchID, ReceiptGitoid: lp.ReceiptGitoid, Status: lp.Status,
		Observer: nodeevidence.PrivilegeObserver{Client: nodeevidence.ObserverClientDescendants},
		Changes:  []nodeevidence.PrivilegeChange{}, RootExecs: []nodeevidence.PrivilegeExec{}}
	got, err := json.Marshal(lp)
	if err != nil {
		return err
	}
	want, err := json.Marshal(blank)
	if err != nil {
		return err
	}
	if string(got) != string(want) {
		return fmt.Errorf("launch-privilege: a %s statement carries no observer, zero counts and no rows", lp.Status)
	}
	return nil
}
