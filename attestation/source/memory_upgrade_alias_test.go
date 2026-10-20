// jade:ring local

package source

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/dsse"
	intoto "github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/stretchr/testify/require"
)

// TestMemorySourceUpgradeAliasIsOneWay: a search naming any secretscan v0.1
// spelling finds a cred-leak/v0.2 collection, and a search naming v0.2 finds
// no v0.1 collection (#14387, docs/design/planned/secretscan-finding-redaction.md
// section 6).
func TestMemorySourceUpgradeAliasIsOneWay(t *testing.T) {
	const (
		v02 = "https://aflock.ai/attestations/cred-leak/v0.2"
		v01 = "https://aflock.ai/attestations/cred-leak/v0.1"
		old = "https://aflock.ai/attestations/secretscan/v0.1"
	)
	digest := strings.Repeat("ab", 32)
	search := func(stored, wanted string) int {
		t.Helper()
		coll := attestation.Collection{Name: "scan", Attestations: []attestation.CollectionAttestation{{
			Type: stored, Attestation: attestation.NewRawAttestation(stored, json.RawMessage(`{"findings":[]}`)),
		}}}
		predicate, err := json.Marshal(coll)
		require.NoError(t, err)
		payload, err := json.Marshal(intoto.Statement{
			Type:          "https://in-toto.io/Statement/v0.1",
			Subject:       []intoto.Subject{{Name: "x", Digest: map[string]string{"sha256": digest}}},
			PredicateType: attestation.CollectionType,
			Predicate:     predicate,
		})
		require.NoError(t, err)
		src := NewMemorySource()
		require.NoError(t, src.LoadEnvelope("ref", dsse.Envelope{Payload: payload, PayloadType: "application/vnd.in-toto+json"}))
		got, err := src.Search(context.Background(), "scan", []string{"sha256:" + digest}, []string{wanted})
		require.NoError(t, err)
		return len(got)
	}
	require.Equal(t, 1, search(v02, v02), "precondition: the collection is found under its own type")
	require.Equal(t, 1, search(v02, old), "a step naming secretscan/v0.1 must find v0.2 evidence")
	require.Equal(t, 1, search(v02, v01), "a step naming cred-leak/v0.1 must find v0.2 evidence")
	require.Equal(t, 0, search(old, v02), "a step naming v0.2 must not find secretscan/v0.1 evidence")
	require.Equal(t, 0, search(v01, v02), "a step naming v0.2 must not find cred-leak/v0.1 evidence")
}
