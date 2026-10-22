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

package workflow

import (
	"crypto"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/stretchr/testify/require"
)

// recordingSigner is an EnvelopeSigner that keeps every statement it was
// handed and answers with an unsigned envelope over exactly those bytes.
type recordingSigner struct {
	payloadTypes []string
	statements   [][]byte
	err          error
}

func (r *recordingSigner) sign(payloadType string, statement []byte) (dsse.Envelope, error) {
	r.payloadTypes = append(r.payloadTypes, payloadType)
	r.statements = append(r.statements, append([]byte(nil), statement...))
	if r.err != nil {
		return dsse.Envelope{}, r.err
	}
	return dsse.Envelope{PayloadType: payloadType, Payload: statement}, nil
}

func TestEnvelopeSignerGetsTheExactStatementBytes(t *testing.T) {
	a := &bulkAttestor{name: "bulk", typeURI: "https://example.test/attestations/bulk/v0.1", body: "hello"}
	subjects := map[string]cryptoutil.DigestSet{"launch-receipt": {{Hash: 5, GitOID: true}: "ab"}}
	want, err := marshalStatement(a, a.Type(), subjects, []string{"launch-receipt"})
	require.NoError(t, err)

	rec := &recordingSigner{}
	env, err := createAndSignEnvelope(a, a.Type(), subjects, []string{"launch-receipt"}, 1<<20, rec.sign)
	require.NoError(t, err)
	require.Equal(t, []string{intoto.PayloadType}, rec.payloadTypes)
	require.Equal(t, want, rec.statements[0], "the hook must receive marshalStatement's bytes, unchanged")
	require.Equal(t, want, env.Payload)
}

func TestEnvelopeSignerSignsTheRunsCollection(t *testing.T) {
	rec := &recordingSigner{}
	a := &bulkAttestor{name: "bulk", typeURI: "https://example.test/attestations/bulk/v0.1", body: "hello"}
	result, err := Run("node", RunWithEnvelopeSigner(rec.sign), RunWithAttestors([]attestation.Attestor{a}))
	require.NoError(t, err)
	require.Len(t, rec.statements, 1)
	require.Equal(t, rec.statements[0], result.SignedEnvelope.Payload)
	require.Contains(t, string(rec.statements[0]), attestation.CollectionType)
}

func TestEnvelopeSignerNeverSeesAnOversizedStatement(t *testing.T) {
	rec := &recordingSigner{}
	a := &bulkAttestor{name: "bulk", typeURI: "https://example.test/attestations/bulk/v0.1", body: strings.Repeat("x", 64<<10)}
	_, err := Run("big", RunWithEnvelopeSigner(rec.sign), RunWithAttestors([]attestation.Attestor{a}), RunWithMaxStatementBytes(16<<10))
	var tooLarge *StatementTooLargeError
	require.True(t, errors.As(err, &tooLarge), "want the size refusal, got %v", err)
	require.Empty(t, rec.statements, "an oversized statement must be refused before the hook")
}

func TestEnvelopeSignerFailureFailsTheRun(t *testing.T) {
	rec := &recordingSigner{err: errors.New("socket gone")}
	a := &bulkAttestor{name: "bulk", typeURI: "https://example.test/attestations/bulk/v0.1", body: "hello"}
	result, err := Run("dies", RunWithEnvelopeSigner(rec.sign), RunWithAttestors([]attestation.Attestor{a}))
	require.ErrorContains(t, err, "socket gone")
	require.Empty(t, result.SignedEnvelope.Payload)
}

func TestEnvelopeSignerRefusesEveryOtherWayToSign(t *testing.T) {
	rec := &recordingSigner{}
	cases := map[string]RunOption{
		"signers":      RunWithSigners(sizeTestSigner(t)),
		"timestampers": RunWithTimestampers(timestamp.FakeTimestamper{}),
		"insecure":     RunWithInsecure(true),
	}
	for name, opt := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := RunWithExports("mixed", RunWithEnvelopeSigner(rec.sign), opt)
			require.ErrorContains(t, err, "envelope signer cannot be combined")
		})
	}
	require.NoError(t, validateRunOpts(runOptions{stepName: "alone", envelopeSigner: rec.sign}),
		"an envelope signer is a signer: no local signer is needed beside it")
	require.Empty(t, rec.statements)
}

// A companion carries the companion subjects only when they are set; unset,
// its statement is byte for byte what the workflow framed before the option
// existed: its own subjects, none leading.
func TestCompanionSubjectsLeadCompanionsOnlyWhenSet(t *testing.T) {
	receipt := map[string]cryptoutil.DigestSet{"launch-receipt": {{Hash: crypto.SHA256, GitOID: true}: "ab"}}
	newParent := func() (*companionParent, *inventoryCompanion) {
		inv := &inventoryCompanion{body: "files"}
		return &companionParent{
			bulkAttestor: bulkAttestor{name: "material", typeURI: "https://example.test/attestations/material/v0.3", body: "compact"},
			companions:   []attestation.Attestor{inv},
		}, inv
	}

	plain := &recordingSigner{}
	parent, inv := newParent()
	_, err := RunWithExports("plain", RunWithEnvelopeSigner(plain.sign), RunWithAttestors([]attestation.Attestor{parent}))
	require.NoError(t, err)
	want, err := marshalStatement(inv, inv.Type(), nil, nil)
	require.NoError(t, err)
	require.Equal(t, want, plain.statements[0], "without the option a companion is framed exactly as before")

	bound := &recordingSigner{}
	parent, _ = newParent()
	_, err = RunWithExports("bound", RunWithEnvelopeSigner(bound.sign), RunWithAttestors([]attestation.Attestor{parent}),
		RunWithCompanionSubjects(receipt), RunWithAdditionalSubjects(receipt))
	require.NoError(t, err)
	require.Len(t, bound.statements, 2, "companion, then collection")
	for i, raw := range bound.statements {
		var st intoto.Statement
		require.NoError(t, json.Unmarshal(raw, &st))
		require.Equal(t, "launch-receipt", st.Subject[0].Name, "statement %d leads with the receipt", i)
	}
	var companion intoto.Statement
	require.NoError(t, json.Unmarshal(bound.statements[0], &companion))
	require.Equal(t, fileinventory.Type, companion.PredicateType)
	require.Len(t, companion.Subject, 1, "the collection's subjects never reach a companion")
}
