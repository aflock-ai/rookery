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

// jade:ring local

package nodesigner

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

const (
	testReceipt = "1111111111111111111111111111111111111111111111111111111111111111"
	testMax     = 1 << 16
	collection  = "https://aflock.ai/attestation-collection/v0.1"
)

var testLaunch = Launch{ID: "launch-1", ReceiptGitoid: testReceipt, Principal: "spiffe://td/tenant/t/agent/a"}

type fakeBackend struct {
	calls   int
	payload []byte
	refusal *nodeevidence.Refusal
	block   chan struct{}
	entered chan struct{}
}

func (b *fakeBackend) Sign(_ context.Context, _ Launch, _ string, payload []byte) ([]byte, string, *nodeevidence.Refusal) {
	b.calls++
	b.payload = payload
	if b.block != nil {
		close(b.entered)
		<-b.block
	}
	if b.refusal != nil {
		return nil, "", b.refusal
	}
	return []byte(`{"payload":"x"}`), "2222", nil
}

// statement is a collection naming this launch's receipt; edit mutates it
// before it is marshalled.
func statement(edit func(map[string]any)) []byte {
	s := map[string]any{
		"_type": intoto.StatementTypeV1,
		"subject": []any{
			map[string]any{"name": "product", "digest": map[string]any{"sha256": strings.Repeat("ab", 32)}},
			map[string]any{"name": nodeevidence.SubjectLaunchReceipt, "digest": map[string]any{nodeevidence.LaunchReceiptDigest: testReceipt}},
		},
		"predicateType": collection,
		"predicate":     map[string]any{"name": "step"},
	}
	if edit != nil {
		edit(s)
	}
	b, _ := json.Marshal(s)
	return b
}

func request(payload []byte, edit func(*nodeevidence.SignRequest)) string {
	r := nodeevidence.SignRequest{Type: nodeevidence.MsgSignRequest, LaunchID: testLaunch.ID, ReceiptGitoid: testReceipt,
		PayloadType: intoto.PayloadType, PayloadB64: base64.StdEncoding.EncodeToString(payload)}
	if edit != nil {
		edit(&r)
	}
	b, _ := json.Marshal(r)
	return string(b) + "\n"
}

// conn is one connection: the request line in, the answer out.
type conn struct {
	io.Reader
	io.Writer
}

// exchange serves line on s and returns the answer line.
func exchange(s *Server, line string) ([]byte, error) {
	out := &bytes.Buffer{}
	err := s.Serve(context.Background(), conn{strings.NewReader(line), out})
	return out.Bytes(), err
}

func serve(t *testing.T, s *Server, line string) nodeevidence.SignResult {
	t.Helper()
	out, err := exchange(s, line)
	require.NoError(t, err)
	var res nodeevidence.SignResult
	require.NoError(t, json.Unmarshal(out, &res))
	require.NoError(t, res.Check(), "every answer is a well-formed sign.result")
	return res
}

func newServer(b *fakeBackend) *Server {
	return &Server{Launch: testLaunch, Backend: b, MaxStatementBytes: testMax}
}

func TestSignerSignsTheExactBytesItChecked(t *testing.T) {
	b := &fakeBackend{}
	payload := statement(nil)
	res := serve(t, newServer(b), request(payload, nil))
	require.Nil(t, res.Refusal)
	assert.Equal(t, payload, b.payload)
	assert.Equal(t, "2222", res.Gitoid)
}

// A compact collection's detached file inventory is signed when it names this
// launch's receipt, exactly as the collection must.
func TestSignerSignsAFileInventoryBoundToThisLaunch(t *testing.T) {
	b := &fakeBackend{}
	payload := inventoryStatement(t, "product", inventoryBody(t, "product", 3))
	res := serve(t, newServer(b), request(payload, nil))
	require.Nil(t, res.Refusal)
	assert.Equal(t, payload, b.payload)
}

func TestSignerRefusesEveryRowItOwns(t *testing.T) {
	// One ceiling for every kind, so "over the cap" is one cap.
	withInventoryCeiling(t, testMax)
	setSubjects := func(subjects ...any) func(map[string]any) {
		return func(s map[string]any) { s["subject"] = subjects }
	}
	receipt := map[string]any{"name": nodeevidence.SubjectLaunchReceipt, "digest": map[string]any{nodeevidence.LaunchReceiptDigest: testReceipt}}
	product := map[string]any{"name": "p", "digest": map[string]any{"sha256": "ab"}}
	cases := []struct {
		name string
		line string
		code string
	}{
		{"oversize line", strings.Repeat("x", nodeevidence.SignRequestLineCap(testMax)+10) + "\n", nodeevidence.RefuseSignerOversize},
		{"oversize statement", request(statement(func(s map[string]any) {
			s["predicate"] = map[string]any{"pad": strings.Repeat("a", testMax)}
		}), nil), nodeevidence.RefuseSignerOversize},
		{"not json", "nope\n", nodeevidence.RefuseSignerRequest},
		{"unknown request member", `{"type":"sign.info","extra":1}` + "\n", nodeevidence.RefuseSignerRequest},
		{"doubled request key", `{"type":"sign.info","type":"sign.info"}` + "\n", nodeevidence.RefuseSignerRequest},
		{"payload not base64", request(nil, func(r *nodeevidence.SignRequest) { r.PayloadB64 = "!!" }), nodeevidence.RefuseSignerRequest},
		{"duplicate predicateType", request([]byte(`{"_type":"`+intoto.StatementTypeV1+`","subject":[],"predicateType":"`+collection+`","predicate":{},"predicateType":"https://slsa.dev/provenance/v1"}`), nil), nodeevidence.RefuseSignerRequest},
		// encoding/json fills a struct field from any case of its name; a
		// case-sensitive reader of the same bytes reads the exact member.
		{"predicateType shadowed by another case", request(statement(func(s map[string]any) {
			s["predicateType"] = "https://aflock.ai/policy/v0.1"
			s["PredicateType"] = collection
		}), nil), nodeevidence.RefuseSignerRequest},
		// The review's exact payload: the policy type first, the collection type last.
		{"policy predicateType then a collection PredicateType", request([]byte(`{"_type":"`+intoto.StatementTypeV1+
			`","subject":[{"name":"launch-receipt","digest":{"gitoid:sha256":"`+testReceipt+`"}}],"predicate":{},`+
			`"predicateType":"https://aflock.ai/policy/v0.1","PredicateType":"`+collection+`"}`), nil), nodeevidence.RefuseSignerRequest},
		{"predicateType only in another case", request(statement(func(s map[string]any) {
			delete(s, "predicateType")
			s["PREDICATETYPE"] = collection
		}), nil), nodeevidence.RefuseSignerRequest},
		{"_type in another case", request(statement(func(s map[string]any) {
			delete(s, "_type")
			s["_Type"] = intoto.StatementTypeV1
		}), nil), nodeevidence.RefuseSignerRequest},
		{"subject name in another case", request(statement(setSubjects(receipt,
			map[string]any{"Name": "p", "digest": map[string]any{"sha256": "ab"}})), nil), nodeevidence.RefuseSignerRequest},
		{"launch-receipt digest shadowed by another case", request(statement(setSubjects(product,
			map[string]any{"name": nodeevidence.SubjectLaunchReceipt, "digest": map[string]any{"sha256": "ab"},
				"Digest": map[string]any{nodeevidence.LaunchReceiptDigest: testReceipt}})), nil), nodeevidence.RefuseSignerRequest},
		{"unknown statement member", request(statement(func(s map[string]any) { s["extra"] = 1 }), nil), nodeevidence.RefuseSignerRequest},
		{"v0.1 statement", request(statement(func(s map[string]any) { s["_type"] = intoto.StatementType }), nil), nodeevidence.RefuseSignerRequest},
		{"predicate not an object", request(statement(func(s map[string]any) { s["predicate"] = []any{} }), nil), nodeevidence.RefuseSignerRequest},
		{"no subjects", request(statement(setSubjects()), nil), nodeevidence.RefuseSignerRequest},
		{"unknown digest algorithm", request(statement(setSubjects(receipt, map[string]any{"name": "p", "digest": map[string]any{"md5": "ab"}})), nil), nodeevidence.RefuseSignerRequest},
		{"uppercase digest", request(statement(setSubjects(receipt, map[string]any{"name": "p", "digest": map[string]any{"sha256": "AB"}})), nil), nodeevidence.RefuseSignerRequest},
		{"wrong payload type", request(statement(nil), func(r *nodeevidence.SignRequest) { r.PayloadType = "application/json" }), nodeevidence.RefuseSignerType},
		{"policy predicate", request(statement(func(s map[string]any) { s["predicateType"] = "https://aflock.ai/policy/v0.1" }), nil), nodeevidence.RefuseSignerType},
		{"legacy collection type", request(statement(func(s map[string]any) {
			s["predicateType"] = "https://witness.testifysec.com/attestation-collection/v0.1"
		}), nil), nodeevidence.RefuseSignerType},
		{"launch-receipt absent", request(statement(setSubjects(product)), nil), nodeevidence.RefuseSignerBinding},
		{"launch-receipt doubled", request(statement(setSubjects(receipt, receipt)), nil), nodeevidence.RefuseSignerBinding},
		{"launch-receipt for another launch", request(statement(setSubjects(map[string]any{"name": nodeevidence.SubjectLaunchReceipt,
			"digest": map[string]any{nodeevidence.LaunchReceiptDigest: strings.Repeat("2", 64)}})), nil), nodeevidence.RefuseSignerBinding},
		{"launch-receipt with a second digest", request(statement(setSubjects(map[string]any{"name": nodeevidence.SubjectLaunchReceipt,
			"digest": map[string]any{nodeevidence.LaunchReceiptDigest: testReceipt, "sha256": "ab"}})), nil), nodeevidence.RefuseSignerBinding},
		{"file inventory for another launch", request(statement(func(s map[string]any) {
			s["predicateType"] = fileinventory.Type
			s["subject"] = []any{map[string]any{"name": nodeevidence.SubjectLaunchReceipt,
				"digest": map[string]any{nodeevidence.LaunchReceiptDigest: strings.Repeat("2", 64)}}}
		}), nil), nodeevidence.RefuseSignerBinding},
		{"file inventory naming no receipt", request(statement(func(s map[string]any) {
			s["predicateType"] = fileinventory.Type
			s["subject"] = []any{product}
		}), nil), nodeevidence.RefuseSignerBinding},
		{"request names another launch", request(statement(nil), func(r *nodeevidence.SignRequest) { r.LaunchID = "launch-2" }), nodeevidence.RefuseSignerBinding},
		{"request names another receipt", request(statement(nil), func(r *nodeevidence.SignRequest) { r.ReceiptGitoid = strings.Repeat("3", 64) }), nodeevidence.RefuseSignerBinding},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := &fakeBackend{}
			res := serve(t, newServer(b), tc.line)
			require.NotNil(t, res.Refusal)
			assert.Equal(t, tc.code, res.Refusal.Code)
			assert.Zero(t, b.calls, "nothing reaches the signer")
			assert.NotContains(t, res.Refusal.Message, "pad", "no agent bytes in a refusal")
		})
	}
}

func TestSignerPassesTheBackendRefusalThrough(t *testing.T) {
	b := &fakeBackend{refusal: &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerTimestamp, Message: "tsa down"}}
	res := serve(t, newServer(b), request(statement(nil), nil))
	require.NotNil(t, res.Refusal)
	assert.Equal(t, nodeevidence.RefuseSignerTimestamp, res.Refusal.Code)
	assert.Empty(t, res.EnvelopeB64)
}

func TestSignerStopsAtTheQuota(t *testing.T) {
	b := &fakeBackend{}
	s := newServer(b)
	for range Quota {
		require.Nil(t, serve(t, s, request(statement(nil), nil)).Refusal)
	}
	res := serve(t, s, request(statement(nil), nil))
	require.NotNil(t, res.Refusal)
	assert.Equal(t, nodeevidence.RefuseSignerQuota, res.Refusal.Code)
	assert.Equal(t, Quota, b.calls)
}

func TestSignerSignsOneAtATime(t *testing.T) {
	b := &fakeBackend{block: make(chan struct{}), entered: make(chan struct{})}
	s := newServer(b)
	s.Wait = 20 * time.Millisecond
	first := make(chan string)
	go func() {
		out, _ := exchange(s, request(statement(nil), nil))
		first <- string(out)
	}()
	<-b.entered

	res := serve(t, s, request(statement(nil), nil))
	require.NotNil(t, res.Refusal)
	assert.Equal(t, nodeevidence.RefuseSignerBusy, res.Refusal.Code)
	close(b.block)
	assert.Contains(t, <-first, `"gitoid":"2222"`)
}

func TestSignInfoNamesTheLaunch(t *testing.T) {
	out, err := exchange(newServer(&fakeBackend{}), `{"type":"sign.info"}`+"\n")
	require.NoError(t, err)
	var info nodeevidence.SignInfo
	require.NoError(t, json.Unmarshal(out, &info))
	assert.Equal(t, nodeevidence.SignInfo{Type: nodeevidence.MsgSignInfoResult, LaunchID: "launch-1", ReceiptGitoid: testReceipt,
		Principal: testLaunch.Principal, MaxStatementBytes: testMax, PayloadType: intoto.PayloadType, PredicateTypes: PredicateTypes}, info)
}

// Signed lists only envelopes the backend returned as uploaded: [] before
// any, nothing for a refusal or a request refused before the backend.
func TestSignedListsOnlyUploadedEnvelopes(t *testing.T) {
	b := &fakeBackend{}
	s := newServer(b)
	require.NotNil(t, s.Signed())
	require.Empty(t, s.Signed())
	require.NotNil(t, serve(t, s, request(statement(nil), func(r *nodeevidence.SignRequest) { r.LaunchID = "other" })).Refusal)
	b.refusal = &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerUpload, Message: "x"}
	require.NotNil(t, serve(t, s, request(statement(nil), nil)).Refusal)
	require.Empty(t, s.Signed())
	b.refusal = nil
	require.Nil(t, serve(t, s, request(statement(nil), nil)).Refusal)
	require.Equal(t, []string{"2222"}, s.Signed())
}
