// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package workflow

import (
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

// detachableAttestor holds its bulk inline until asked to move it into a
// companion, the way command-run's trace and product's inventory do.
type detachableAttestor struct {
	companionParent
	bulk     string
	detached bool
	asked    int
}

func (d *detachableAttestor) MarshalJSON() ([]byte, error) {
	if d.detached {
		return d.bulkAttestor.MarshalJSON()
	}
	return (&bulkAttestor{body: d.bulk}).MarshalJSON()
}

func (d *detachableAttestor) DetachForSize() (string, bool) {
	d.asked++
	if d.detached {
		return "", false
	}
	d.detached = true
	d.companions = []attestation.Attestor{&inventoryCompanion{body: d.bulk}}
	return "test bulk", true
}

func (d *detachableAttestor) Companions() []attestation.Attestor {
	if !d.detached {
		return nil
	}
	return d.companions
}

func newDetachable(bulk int) *detachableAttestor {
	return &detachableAttestor{
		companionParent: companionParent{bulkAttestor: bulkAttestor{
			name: "trace", typeURI: "https://example.test/attestations/trace/v0.1", body: "skeleton",
		}},
		bulk: strings.Repeat("x", bulk),
	}
}

// A collection over the limit whose attestors are each under their own split
// thresholds (the general case behind the kyverno refusal) moves the bulk to
// signed companions and signs, instead of refusing the step.
func TestCollectionOverTheLimitDetachesInsteadOfRefusing(t *testing.T) {
	signer := sizeTestSigner(t)
	d := newDetachable(1 << 16)
	results, err := RunWithExports("size-probe", RunWithSigners(signer),
		RunWithAttestors([]attestation.Attestor{d}), RunWithMaxStatementBytes(4096))
	require.NoError(t, err, "a detachable attestor over the limit must be moved, not refused")
	require.True(t, d.detached)
	require.Len(t, results, 2, "the companion and the collection")
	require.Greater(t, len(results[0].SignedEnvelope.Payload), 4096, "the bulk went to the companion")
	require.LessOrEqual(t, len(results[1].SignedEnvelope.Payload), 4096, "the collection fits")
}

// Under the limit nothing moves: evidence that signs today keeps its shape.
func TestCollectionUnderTheLimitDetachesNothing(t *testing.T) {
	signer := sizeTestSigner(t)
	d := newDetachable(16)
	results, err := RunWithExports("size-probe", RunWithSigners(signer),
		RunWithAttestors([]attestation.Attestor{d}), RunWithMaxStatementBytes(4096))
	require.NoError(t, err)
	require.False(t, d.detached)
	require.Zero(t, d.asked, "nobody is asked to detach when the statement fits")
	require.Len(t, results, 1)
}

// Still over after detaching: refused as before, and the refusal says what was
// already moved so the operator does not chase the attestor that is no longer
// the problem.
func TestStillOverAfterDetachingSaysWhatMoved(t *testing.T) {
	signer := sizeTestSigner(t)
	d := newDetachable(1 << 16)
	inline := &bulkAttestor{name: "stdout", typeURI: "https://example.test/attestations/stdout/v0.1", body: strings.Repeat("y", 1<<14)}
	_, err := RunWithExports("size-probe", RunWithSigners(signer),
		RunWithAttestors([]attestation.Attestor{d, inline}), RunWithMaxStatementBytes(4096))
	var tooLarge *StatementTooLargeError
	require.True(t, errors.As(err, &tooLarge), "still over must refuse: %v", err)
	require.Equal(t, []string{"test bulk"}, tooLarge.Detached)
	require.Equal(t, "https://example.test/attestations/stdout/v0.1", tooLarge.Contributors[0].Type,
		"what remains is what the breakdown names")
}

// 0 is unlimited, so nothing is measured or moved.
func TestNoLimitDetachesNothing(t *testing.T) {
	signer := sizeTestSigner(t)
	d := newDetachable(1 << 16)
	_, err := RunWithExports("size-probe", RunWithSigners(signer), RunWithAttestors([]attestation.Attestor{d}))
	require.NoError(t, err)
	require.Zero(t, d.asked)
}
