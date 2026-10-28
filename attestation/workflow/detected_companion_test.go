// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package workflow

import (
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/require"
)

// failedWithCompanion is command-run after a wrapped command exited non-zero:
// Attest reports a detection error (the evidence is still recordable and goes
// in the collection), and its predicate is a skeleton naming a companion.
type failedWithCompanion struct{}

func (failedWithCompanion) Name() string                 { return "command-run" }
func (failedWithCompanion) Type() string                 { return "https://example.test/attestations/skeleton/v0.1" }
func (failedWithCompanion) RunType() attestation.RunType { return attestation.ExecuteRunType }
func (failedWithCompanion) Schema() *jsonschema.Schema   { return nil }
func (failedWithCompanion) Attest(*attestation.AttestationContext) error {
	return attestation.NewDetectionError("command exited with status 1")
}
func (failedWithCompanion) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{"companion": "sha256-of-the-trace"})
}
func (failedWithCompanion) Companions() []attestation.Attestor {
	return []attestation.Attestor{&inventoryCompanion{body: "the full trace"}}
}

// The kyverno probe re-run: the failed build's collection carried a
// command-run/v0.3 skeleton, but its trace companion was never signed, because
// companions were emitted only for attestors with no error at all. The
// skeleton then named a companion that did not exist, and the trace was lost.
// Whatever goes in the collection must have its companions signed beside it.
func TestRecordableFailedAttestorStillSignsItsCompanions(t *testing.T) {
	signer := sizeTestSigner(t)
	results, err := RunWithExports("build", RunWithSigners(signer),
		RunWithAttestors([]attestation.Attestor{failedWithCompanion{}}))
	require.Error(t, err, "the command still failed and the run says so")

	var companion, collection bool
	for _, r := range results {
		if r.AttestorName == "command-run/material-inventory" {
			companion = len(r.SignedEnvelope.Signatures) == 1
		}
		if r.Collection.Name != "" {
			for _, a := range r.Collection.Attestations {
				collection = collection || a.Type == "https://example.test/attestations/skeleton/v0.1"
			}
		}
	}
	require.True(t, collection, "precondition: the failed attestor's evidence is in the collection")
	require.True(t, companion, "its companion must be signed too, or the collection names evidence that does not exist")
}
