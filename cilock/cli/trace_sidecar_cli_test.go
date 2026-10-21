// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

// jade:ring local

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/stretchr/testify/require"
)

func traceCompanionEnvelope(t *testing.T, predicateType string, predicate []byte) dsse.Envelope {
	t.Helper()
	payload, err := json.Marshal(intoto.Statement{Type: intoto.StatementType, PredicateType: predicateType, Predicate: predicate})
	require.NoError(t, err)
	return dsse.Envelope{PayloadType: intoto.PayloadType, Payload: payload}
}

// `cilock verify` hydrates a skeleton from the envelopes it loaded. A companion
// is indexed under the sha256 of its predicate bytes exactly as signed, which is
// the digest the skeleton names, and nothing else is indexed as one.
func TestVerifyIndexesATraceCompanionByItsPredicateDigest(t *testing.T) {
	body := []byte(`{"_meta":{"version":"v0.2"},"processes":[]}`)
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])

	ix := indexMaterialManifests([]dsse.Envelope{traceCompanionEnvelope(t, commandrun.TraceCompanionType, body)})
	got, ok := ix.lookup(digest)
	require.True(t, ok)
	require.Equal(t, body, got)

	other := indexMaterialManifests([]dsse.Envelope{traceCompanionEnvelope(t, "https://aflock.ai/attestations/command-run/v0.2", body)})
	_, ok = other.lookup(digest)
	require.False(t, ok, "only a command-run-trace envelope is a companion")
}

func TestVerifyRefusesToIndexAnOversizedTraceCompanion(t *testing.T) {
	// A JSON string, which encoding/json leaves as it is (blanks inside an array would be compacted away).
	big := make([]byte, commandrun.MaxTraceCompanionBytes+1)
	for i := range big {
		big[i] = 'a'
	}
	big[0], big[len(big)-1] = '"', '"'
	require.Empty(t, indexMaterialManifests([]dsse.Envelope{traceCompanionEnvelope(t, commandrun.TraceCompanionType, big)}))
}

// The companion sits beside --outfile like the inventories do, so a re-run into
// the same outfile is refused before the build, not after.
func TestTraceCompanionBlocksAReusedOutfile(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "build.json")
	companion := out + "-command-run-command-run-trace.json"
	require.Equal(t, out+traceCompanionSuffix, companion)
	require.NoError(t, os.WriteFile(companion, []byte("earlier"), 0o600))

	err := refuseTakenEvidencePaths(out, true)
	require.Error(t, err)
	require.Contains(t, err.Error(), companion)
	require.Contains(t, err.Error(), "the command-run trace companion written beside --outfile")
	require.Contains(t, companionPaths(out), companion, "a suggested fresh outfile must have a free companion too")
}

// The threshold is an operator knob, and 0 turns the split off. Its default is
// the statement limit cilock signs under (#13415): a trace that fits today keeps
// signing command-run/v0.2, so a verifier that predates v0.3 refuses only
// evidence the default limit already refused at signing.
func TestRunExposesTheTraceSplitThreshold(t *testing.T) {
	f := RunCmd().Flags().Lookup("attestor-command-run-trace-split-threshold")
	require.NotNil(t, f)
	require.Equal(t, "4194304", f.DefValue)
	require.Equal(t, strconv.Itoa(options.DefaultMaxAttestationBytes), f.DefValue,
		"the split default must track --max-attestation-bytes' default")
	require.Equal(t, options.DefaultMaxAttestationBytes, commandrun.DefaultTraceSplitThreshold)
}
