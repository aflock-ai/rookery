// jade:ring local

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
	"context"
	"crypto"
	"crypto/elliptic"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/stretchr/testify/require"
)

func observedPrivilege(receiptGitoid string) nodeevidence.LaunchPrivilege {
	return nodeevidence.LaunchPrivilege{
		LaunchID: "0e9d6b1c-4a0f-4c2e-9a51-6f1d2c3b4a50", ReceiptGitoid: receiptGitoid, Status: nodeevidence.StatusObserved,
		Observer: nodeevidence.PrivilegeObserver{Client: nodeevidence.ObserverClientDescendants, Version: "0.1.0", CDHash: strings.Repeat("c", 40), Signing: nodeevidence.ObserverSigningDevelopment},
		Events:   nodeevidence.PrivilegeEvents{Total: 18, Exec: 6, Fork: 6, Exit: 6},
		Seq:      nodeevidence.PrivilegeSeq{MinMessageVersion: 11},
		Changes:  []nodeevidence.PrivilegeChange{},
		RootPID:  4243,
		RootExecs: []nodeevidence.PrivilegeExec{{PID: 4243, CDHash: strings.Repeat("e", 40)},
			{PID: 4243, CDHash: strings.Repeat("d", 40)}},
	}
}

// The statement that closes a launch names the receipt it started under, by
// gitoid, and carries the receipt's own two subjects, signed by the same
// node key: the binding B5 checks.
func TestPrivilegeStatementBindsToTheReceipt(t *testing.T) {
	session, node := key(t, elliptic.P256()), key(t, elliptic.P256())
	signer := cryptoutil.NewECDSASigner(node, crypto.SHA256)
	ts := timestamp.FakeTimestamper{T: time.Now()}
	rstmt, err := Statement(fixture(t, &session.PublicKey), &node.PublicKey)
	require.NoError(t, err)
	receipt, err := Sign(context.Background(), rstmt, signer, ts)
	require.NoError(t, err)

	pstmt, err := PrivilegeStatement(observedPrivilege(Gitoid(receipt)), &session.PublicKey, &node.PublicKey)
	require.NoError(t, err)
	env, err := Sign(context.Background(), pstmt, signer, ts)
	require.NoError(t, err)

	var penv dsse.Envelope
	require.NoError(t, json.Unmarshal(env, &penv))
	_, err = penv.Verify(dsse.VerifyWithVerifiers(cryptoutil.NewECDSAVerifier(&node.PublicKey, crypto.SHA256)))
	require.NoError(t, err)
	var ps, rs intoto.Statement
	require.NoError(t, json.Unmarshal(penv.Payload, &ps))
	require.NoError(t, json.Unmarshal(rstmt, &rs))
	require.Equal(t, nodeevidence.PrivilegePredicateType, ps.PredicateType)
	require.Equal(t, rs.Subject, ps.Subject)
	var lp nodeevidence.LaunchPrivilege
	require.NoError(t, json.Unmarshal(ps.Predicate, &lp))
	require.Equal(t, Gitoid(receipt), lp.ReceiptGitoid)
	require.Empty(t, nodeevidence.PrivilegeFailures(lp))
}

// A statement that fails B5 is still signed: that is the answer. One the
// verifier could not bind, or whose shape the schema refuses, is not.
func TestPrivilegeStatementRefusesWhatItCannotStandBehind(t *testing.T) {
	session, node := key(t, elliptic.P256()), key(t, elliptic.P256())
	gitoid := "gitoid:blob:sha256:" + strings.Repeat("a", 64)
	blank := func(status string) nodeevidence.LaunchPrivilege {
		return nodeevidence.LaunchPrivilege{LaunchID: "0e9d6b1c-4a0f-4c2e-9a51-6f1d2c3b4a50", ReceiptGitoid: gitoid, Status: status,
			Observer: nodeevidence.PrivilegeObserver{Client: nodeevidence.ObserverClientDescendants}, Changes: []nodeevidence.PrivilegeChange{},
			RootExecs: []nodeevidence.PrivilegeExec{}}
	}
	signed := map[string]func(*nodeevidence.LaunchPrivilege){
		"a privilege change": func(lp *nodeevidence.LaunchPrivilege) {
			lp.PrivilegeChanges = 1
			lp.Changes = []nodeevidence.PrivilegeChange{{Kind: "creds", PID: 7, RUID: 501}}
		},
		"an outlived child": func(lp *nodeevidence.LaunchPrivilege) { lp.Outlived = 1 },
		"dropped events":    func(lp *nodeevidence.LaunchPrivilege) { lp.Seq.Dropped = 4 },
		"unavailable":       func(lp *nodeevidence.LaunchPrivilege) { *lp = blank(nodeevidence.StatusUnavailable) },
		"failed":            func(lp *nodeevidence.LaunchPrivilege) { *lp = blank(nodeevidence.StatusFailed) },
	}
	for name, mut := range signed {
		lp := observedPrivilege(gitoid)
		mut(&lp)
		_, err := PrivilegeStatement(lp, &session.PublicKey, &node.PublicKey)
		require.NoError(t, err, name)
	}
	refused := map[string]func(*nodeevidence.LaunchPrivilege){
		"no receipt":                func(lp *nodeevidence.LaunchPrivilege) { lp.ReceiptGitoid = "" },
		"a bare receipt digest":     func(lp *nodeevidence.LaunchPrivilege) { lp.ReceiptGitoid = strings.Repeat("a", 64) },
		"no launch":                 func(lp *nodeevidence.LaunchPrivilege) { lp.LaunchID = "" },
		"another client":            func(lp *nodeevidence.LaunchPrivilege) { lp.Observer.Client = "system-extension" },
		"observed with no cdhash":   func(lp *nodeevidence.LaunchPrivilege) { lp.Observer.CDHash = "" },
		"observed with no signing":  func(lp *nodeevidence.LaunchPrivilege) { lp.Observer.Signing = "" },
		"observed as no class":      func(lp *nodeevidence.LaunchPrivilege) { lp.Observer.Signing = "ad-hoc" },
		"observed with agent bytes": func(lp *nodeevidence.LaunchPrivilege) { lp.Observer.Version = "0.1.0 /bin/ps" },
		"unknown status":            func(lp *nodeevidence.LaunchPrivilege) { lp.Status = "partial" },
		"nil rows":                  func(lp *nodeevidence.LaunchPrivilege) { lp.Changes = nil },
		"a kind outside the closed set": func(lp *nodeevidence.LaunchPrivilege) {
			lp.Changes = []nodeevidence.PrivilegeChange{{Kind: "/bin/ps", PID: 1}}
		},
		"a row with no pid": func(lp *nodeevidence.LaunchPrivilege) { lp.Changes = []nodeevidence.PrivilegeChange{{Kind: "creds"}} },
		"unavailable but counts events": func(lp *nodeevidence.LaunchPrivilege) {
			*lp = blank(nodeevidence.StatusUnavailable)
			lp.Events.Exec = 1
		},
		"failed but names the observer": func(lp *nodeevidence.LaunchPrivilege) {
			*lp = blank(nodeevidence.StatusFailed)
			lp.Observer.CDHash = strings.Repeat("c", 40)
		},
		"unavailable but names a signing class": func(lp *nodeevidence.LaunchPrivilege) {
			*lp = blank(nodeevidence.StatusUnavailable)
			lp.Observer.Signing = nodeevidence.ObserverSigningDeveloperID
		},
		"unavailable but carries a row": func(lp *nodeevidence.LaunchPrivilege) {
			*lp = blank(nodeevidence.StatusUnavailable)
			lp.Changes = []nodeevidence.PrivilegeChange{{Kind: "exec", PID: 1}}
		},
		"rows past the cap": func(lp *nodeevidence.LaunchPrivilege) {
			lp.Changes = make([]nodeevidence.PrivilegeChange, nodeevidence.MaxPrivilegeChanges+1)
			for i := range lp.Changes {
				lp.Changes[i] = nodeevidence.PrivilegeChange{Kind: "exec", PID: 1}
			}
		},
	}
	for name, mut := range refused {
		lp := observedPrivilege(gitoid)
		mut(&lp)
		_, err := PrivilegeStatement(lp, &session.PublicKey, &node.PublicKey)
		require.Error(t, err, name)
	}
	_, err := PrivilegeStatement(observedPrivilege(gitoid), &key(t, elliptic.P384()).PublicKey, &node.PublicKey)
	require.Error(t, err, "a P-384 session key")
}
