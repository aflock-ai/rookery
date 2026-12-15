// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package policy

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNoVerifiersReasonLeadsWithTheCause is #24940 item 5: a collection signed
// by a key the policy does not trust was refused with "no verifiers present to
// validate against collection verifiers" as the first line, and the cause (no
// valid signature for the keyids the policy trusts) only on the next one.
func TestNoVerifiersReasonLeadsWithTheCause(t *testing.T) {
	const cause = "failed to verify envelope: no valid signatures for the provided verifiers found for keyids:\n  186ce713: verification failed"
	for _, tc := range []struct {
		name      string
		errs      []error
		wantFirst string
	}{
		{"upstream cause recorded", []error{errors.New(cause)}, "failed to verify envelope: no valid signatures for the provided verifiers found for keyids:"},
		{"no cause recorded", nil, "no verifiers present to validate against collection verifiers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Step{Name: "build"}
			cvr := source.CollectionVerificationResult{
				CollectionEnvelope: source.CollectionEnvelope{
					Statement: intoto.Statement{PredicateType: attestation.CollectionType},
				},
				Errors: tc.errs,
			}
			result := s.checkFunctionaries(context.Background(), nil, []source.CollectionVerificationResult{cvr}, nil)
			require.Len(t, result.Rejected, 1)
			msg := result.Rejected[0].Reason.Error()
			first, _, _ := strings.Cut(msg, "\n")
			assert.Equal(t, tc.wantFirst, first)
			assert.Contains(t, msg, "no verifiers present", "the generic text is kept for readers that match it")
			for _, e := range tc.errs {
				assert.ErrorIs(t, result.Rejected[0].Reason, e, "the upstream error stays in the chain")
			}
		})
	}
}
