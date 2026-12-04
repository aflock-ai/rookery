// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestVerifyCmd_PrintsOneStandardsLine is #24940 item 6 through the real
// command: a passing verify printed the whole ALPS ladder ("to reach ...")
// on stderr. It prints one standards line, and the JSON verdict still
// carries the full guidance.
func TestVerifyCmd_PrintsOneStandardsLine(t *testing.T) {
	f := newOfflineVerifyFixture(t)
	const gitType = "https://aflock.ai/attestations/git/v0.1"
	evidencePath := f.collection(t, "evidence.dsse.json", "source", []string{gitType}, fmt.Sprintf(
		`{"name": "%s/commithash:%s", "digest": {"sha1": "%s"}}`, gitType, gitSHA1Hex, gitSHA1Hex))
	policyPath := f.policy(t, "policy.dsse.json", map[string][]string{"source": {gitType}})

	stdout, stderr, err := f.verify(t, policyPath, "-a", evidencePath, "--subjects", "sha1:"+gitSHA1Hex)
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(stderr, "standards:"), stderr)
	assert.Contains(t, stderr, "(observed ceilings, NOT verified levels); --format json prints the basis and")
	assert.NotContains(t, stderr, "to reach ")

	var verdict VerifyVerdict
	require.NoError(t, json.Unmarshal([]byte(stdout), &verdict), "%s", stdout)
	require.NotNil(t, verdict.Standards, "the JSON verdict carries the guidance")
	assert.NotEmpty(t, verdict.Standards.NextSteps)
}
