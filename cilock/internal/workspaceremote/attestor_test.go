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

package workspaceremote

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/boundaryjudge"
	"github.com/aflock-ai/rookery/attestation/workflow"
)

// The attestor through the workflow `cilock run` uses: a successful grant,
// the step's exit code recorded in the signed collection's predicate, and a
// non-zero exit failing the run without losing the predicate.
func TestWorkspaceRemoteIsSignedWithTheStepsExit(t *testing.T) {
	r := newRig(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAttestor(r.cfg, r.target, io.Discard, false)
	results, runErr := workflow.RunWithExports("test", workflow.RunWithAttestors([]attestation.Attestor{a}),
		workflow.RunWithSigners(cryptoutil.NewECDSASigner(key, crypto.SHA256)))
	if runErr == nil {
		t.Fatal("a step that exited 3 did not fail the run")
	}
	var payload []byte
	for _, res := range results {
		if len(res.SignedEnvelope.Signatures) > 0 {
			payload = res.SignedEnvelope.Payload
		}
	}
	if !bytes.Contains(payload, []byte(Type)) || !bytes.Contains(payload, []byte(`"exit_code":3`)) {
		t.Fatalf("signed collection lacks the workspace-remote predicate with exit 3: %.400s", payload)
	}
	var st intoto.Statement
	if err := json.Unmarshal(payload, &st); err != nil {
		t.Fatal(err)
	}
	if got := boundaryjudge.LaunchReceiptSubjects(st.Subject); len(got) != 0 {
		t.Fatalf("the signed remote collection names launch receipts %v", got)
	}
}

// The workspace-remote predicate is the agent's Declared word. It adds no
// subject, so the collection names no launch-receipt subject on its behalf,
// and boundaryjudge.JudgeCollection, whose only credit path is that subject
// (LaunchReceiptSubjects), cannot read it as node evidence (C6E-D8).
func TestWorkspaceRemoteIsDeclaredAndNamesNoReceipt(t *testing.T) {
	var a attestation.Attestor = NewAttestor(Config{}, NodeTarget{}, nil, false)
	if _, ok := a.(attestation.Subjecter); ok {
		t.Fatal("workspace-remote exports subjects; it must not name a launch receipt")
	}
	if got := boundaryjudge.LaunchReceiptSubjects(nil); len(got) != 0 {
		t.Fatalf("no subjects named receipts %v", got)
	}
	r := newRig(t)
	res, err := r.run(t)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if m["trust"] != TrustDeclared || m["node_reported_toolchain"] == nil {
		t.Fatalf("predicate %s is not labelled declared with the node's record apart", b)
	}
	if a.Type() != "https://aflock.ai/attestations/workspace-remote/v0.1" || a.Schema() == nil {
		t.Fatal("the predicate type must stay versioned with a schema")
	}
}
