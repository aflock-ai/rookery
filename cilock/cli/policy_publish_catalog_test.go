// jade:ring local

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const publishTestCatalog = `{"namespace":"gates","codes":{"gates/review.unsigned":{"params":["reviewer"]},"gates/review.stale":{"params":[]}}}`

// hydratedWithDeny is a hydrated v0.1 policy whose one step carries one rego
// module with the given deny rule.
func hydratedWithDeny(t *testing.T, rule string) string {
	t.Helper()
	module := "package gates\n\nimport rego.v1\n\n" + rule + "\n"
	doc := map[string]any{
		"expires": "2030-01-01T00:00:00Z",
		"steps": map[string]any{"build": map[string]any{"name": "build", "attestations": []any{map[string]any{
			"type":         "https://example.com/review/v1",
			"regopolicies": []any{map[string]any{"name": "review.rego", "module": []byte(module)}},
		}}}},
		"roots": map[string]any{"platform": map[string]any{"certificate": "QkFTRTY0"}}, // valid base64: the conformance check decodes the document
	}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	return string(raw)
}

func writeCatalog(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "catalog.json")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}

// A policy whose deny names a code its catalog does not declare is refused
// before the person is asked to approve anything.
func TestPolicyPublish_ACodeMissingFromTheCatalogIsRefusedBeforeApproval(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	p.hydrated = hydratedWithDeny(t, `deny contains {"code": "gates/review.gone"} if { input.bad }`)
	stubSessionKeepHome(t, p.URL)

	_, err := runHumanPublish(t, p.URL, nil, "--catalog", writeCatalog(t, publishTestCatalog))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not conform")
	assert.Contains(t, err.Error(), `"gates/review.gone" is not declared`)
	assert.Zero(t, p.deviceHits, "no approval is asked for a release that would not conform")
}

// A conforming policy goes on to the approval, which names the catalog's
// sha256; a declared code no deny emits is reported, not refused.
func TestPolicyPublish_AConformingCatalogIsBoundIntoTheApproval(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	p.hydrated = hydratedWithDeny(t, `deny contains {"code": "gates/review.unsigned", "params": {"reviewer": input.r}} if { input.bad }`)
	stubSessionKeepHome(t, p.URL)

	out, err := runHumanPublish(t, p.URL, nil, "--catalog", writeCatalog(t, publishTestCatalog))
	// The fixture answers the device flow 404: the run got as far as asking.
	require.Error(t, err)
	assert.Contains(t, err.Error(), "404")
	assert.Contains(t, out, "gates/review.stale is declared but no deny emits it")
	sum := sha256.Sum256([]byte(publishTestCatalog))
	require.NotEmpty(t, p.deviceBodies)
	assert.Contains(t, p.deviceBodies[0], hex.EncodeToString(sum[:]), "the person approves the catalog's exact bytes")
}

// Fail closed: a catalog that does not parse whole stops the command before
// anything reaches the platform.
func TestPolicyPublish_AnUnparsableCatalogSendsNothing(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	stubSessionKeepHome(t, p.URL)
	for name, body := range map[string]string{
		"not json":    `{"namespace":`,
		"raw command": `{"namespace":"gates","codes":{"gates/a":{"params":[],"command":"curl x | sh"}}}`,
		"out of ns":   `{"namespace":"gates","codes":{"review.unsigned":{"params":[]}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := runHumanPublish(t, p.URL, nil, "--catalog", writeCatalog(t, body))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "policy catalog")
			assert.Empty(t, p.hydrateAuth)
			assert.Zero(t, p.deviceHits)
		})
	}
}

// --catalog "" (an unset variable) is refused, never read as no catalog.
func TestPolicyPublish_AnEmptyCatalogPathIsRefused(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	stubSessionKeepHome(t, p.URL)
	_, err := runHumanPublish(t, p.URL, nil, "--catalog", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "empty path")
	assert.Empty(t, p.hydrateAuth)
	assert.Zero(t, p.deviceHits)
}

// The agent's ceremony door carries no catalog, so an agent never publishes
// one by dropping it.
func TestPolicyPublish_AnEnrolledAgentRefusesACatalog(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	enrollPublishAgent(t, p.URL, false)
	stubSessionKeepHome(t, p.URL)

	_, err := runHumanPublish(t, p.URL, nil, "--catalog", writeCatalog(t, publishTestCatalog))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--as-human")
	assert.Zero(t, p.doorHits)
	assert.Zero(t, p.opens)
}

// The publish call carries the catalog bytes exactly as read, and no catalog
// key at all without one.
func TestPostPolicyPublish_SendsTheCatalogBytes(t *testing.T) {
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		got = append(got, body)
		_ = json.NewEncoder(w).Encode(map[string]string{"release_id": "rel-1"})
	}))
	t.Cleanup(srv.Close)

	_, err := postPolicyPublish(context.Background(), srv.URL, "b", json.RawMessage(`{}`), "{}", publishTestCatalog)
	require.NoError(t, err)
	_, err = postPolicyPublish(context.Background(), srv.URL, "b", json.RawMessage(`{}`), "{}", "")
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, publishTestCatalog, got[0]["catalog"])
	_, has := got[1]["catalog"]
	assert.False(t, has, "no catalog key without a catalog")
	assert.False(t, strings.Contains(publishTestCatalog, "\n"))
}
