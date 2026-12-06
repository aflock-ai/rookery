// jade:ring local

package cli

// An enrolled agent asks for a policy publish with its own credential
// (docs/design/agent-requested-policy-publish.md §7, testifysec/judge#13195).

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

const agentPublishHydrated = `{"expires":"2030-01-01T00:00:00Z","steps":{"build":{"name":"build"}},"roots":{"platform":{"certificate":"BASE64"}}}`

// ceremonyPlatform is the platform side of the agent flow: the door, the
// hydration route and the ceremony routes. Each knob bends one answer.
type ceremonyPlatform struct {
	*httptest.Server
	mu           sync.Mutex
	doorStatus   int
	doorHits     int
	opens        int
	polls        int
	deviceHits   int
	gotDoor      map[string]string
	gotOpen      map[string]any
	hydrateAuth  string
	openAuth     string
	viewTenant   string
	viewSubject  string
	viewType     string
	noResult     bool
	expiresIn    time.Duration
	approvePath  string
	statuses     []string // returned by successive polls; the last repeats
	poll401Once  bool
	sentPoll401  bool
	pollBearers  []string
	mintedTokens int
	hydrated     string   // the hydrated document; agentPublishHydrated when empty
	deviceBodies []string // each device-flow request body, as sent
}

func newCeremonyPlatform(t *testing.T) *ceremonyPlatform {
	t.Helper()
	p := &ceremonyPlatform{doorStatus: http.StatusOK, viewTenant: "tenant-9", viewSubject: draftSHA256(agentPublishHydrated),
		approvePath: "/popup/ceremonies/c-1", expiresIn: 15 * time.Minute, viewType: "https://aflock.ai/policy/v0.1", statuses: []string{"pending", "signed"}}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/agent/ceremony-token", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.doorHits++
		_ = json.NewDecoder(r.Body).Decode(&p.gotDoor)
		if p.doorStatus != http.StatusOK {
			w.WriteHeader(p.doorStatus)
			return
		}
		p.mintedTokens++
		_ = json.NewEncoder(w).Encode(map[string]string{"token": "ceremony-bearer-" + string(rune('0'+p.mintedTokens)), "token_type": "bearer"})
	})
	mux.HandleFunc("/api/pushgate/policies/hydrate", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.hydrateAuth = r.Header.Get("Authorization")
		p.mu.Unlock()
		var req draftReqWire
		_ = json.NewDecoder(r.Body).Decode(&req)
		hydrated := agentPublishHydrated
		if p.hydrated != "" {
			hydrated = p.hydrated
		}
		_ = json.NewEncoder(w).Encode(okHydration(req, hydrated))
	})
	view := func(status string) map[string]any {
		v := map[string]any{"id": "c-1", "kind": "policy-release", "status": status, "tenant_id": p.viewTenant, "payload_type": p.viewType,
			"subject_sha256": p.viewSubject, "approve_path": p.approvePath, "summary": []string{"Policy format: x"},
			"expires_at": time.Now().Add(p.expiresIn).UTC().Format(time.RFC3339)}
		if status == "signed" && !p.noResult {
			v["signer_email"] = "owner@acme.example"
			v["acr"] = "aal2"
			v["result"] = map[string]any{"definition": "gates", "tag": "v1", "release_id": "rel-1", "policy_gitoid": "g-1", "policy_sha256": p.viewSubject}
		}
		return v
	}
	mux.HandleFunc("/api/ceremonies", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.opens++
		p.openAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&p.gotOpen)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(view("pending"))
	})
	mux.HandleFunc("/api/ceremonies/c-1", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.pollBearers = append(p.pollBearers, r.Header.Get("Authorization"))
		if p.poll401Once && !p.sentPoll401 {
			p.sentPoll401 = true
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		i := p.polls
		if i >= len(p.statuses) {
			i = len(p.statuses) - 1
		}
		p.polls++
		_ = json.NewEncoder(w).Encode(view(p.statuses[i]))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		// The device flow, the credential publish endpoint, or anything else
		// but the unauthenticated discovery document the next-step line reads.
		if r.URL.Path != "/.well-known/judge-configuration" {
			p.deviceHits++
			body, _ := io.ReadAll(r.Body)
			p.deviceBodies = append(p.deviceBodies, string(body))
		}
		p.mu.Unlock()
		http.NotFound(w, r)
	})
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	return p
}

func enrollPublishAgent(t *testing.T, platform string, pending bool) {
	t.Helper()
	c := auth.AgentCredential{PlatformURL: platform, TenantID: "tenant-9", AgentID: "a-1", RefreshCredential: agentTestSecret}
	if pending {
		require.NoError(t, auth.SavePendingAgent(c))
		return
	}
	require.NoError(t, auth.SaveAgent(c))
}

func runAgentPublish(t *testing.T, platform string, extra ...string) (string, error) {
	t.Helper()
	orig := agentCeremonyPollInterval
	agentCeremonyPollInterval = time.Millisecond
	t.Cleanup(func() { agentCeremonyPollInterval = orig })
	src := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(src, []byte(`{"expires":"2030-01-01T00:00:00Z","steps":{"build":{"name":"build"}}}`), 0o600))
	cmd := PolicyPublishCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(append([]string{"-f", src, "-d", "gates", "-t", "v1", "--platform-url", platform}, extra...))
	err := cmd.Execute()
	return out.String(), err
}

func TestAgentPolicyPublish_AsksWithItsOwnCredentialAndPrintsTheRelease(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	enrollPublishAgent(t, p.URL, false)
	stubSessionKeepHome(t, p.URL) // a human login is present and must not be used

	out, err := runAgentPublish(t, p.URL)
	require.NoError(t, err, out)
	assert.Equal(t, map[string]string{"tenant_id": "tenant-9", "agent_id": "a-1", "refresh_credential": agentTestSecret}, p.gotDoor)
	assert.Equal(t, "Bearer ceremony-bearer-1", p.hydrateAuth, "hydration uses the ceremony bearer, not the login")
	assert.Equal(t, "Bearer ceremony-bearer-1", p.openAuth)
	assert.Equal(t, "policy-release", p.gotOpen["kind"])
	assert.Equal(t, map[string]any{"payload_type": "https://aflock.ai/policy/v0.1", "source": agentPublishHydrated}, p.gotOpen["subject"], "the ceremony opens over the hydrated bytes")
	assert.Equal(t, map[string]any{"definition": "gates", "tag": "v1"}, p.gotOpen["params"])
	assert.Equal(t, 0, p.deviceHits, "no device flow and no credential publish")
	assert.Equal(t, 1, p.opens)
	assert.Contains(t, out, p.URL+"/popup/ceremonies/c-1")
	assert.Contains(t, out, "sha256:"+draftSHA256(agentPublishHydrated))
	assert.Contains(t, out, "rel-1")
	assert.Contains(t, out, "owner@acme.example at aal2")
	assert.NotContains(t, out, agentTestSecret)
	assert.NotContains(t, out, "ceremony-bearer")
}

func TestAgentPolicyPublish_RefusesACeremonyOverOtherBytesOrAnotherTenant(t *testing.T) {
	for name, bend := range map[string]func(*ceremonyPlatform){
		"subject": func(p *ceremonyPlatform) { p.viewSubject = strings.Repeat("ab", 32) },
		"tenant":  func(p *ceremonyPlatform) { p.viewTenant = "tenant-other" },
		"path":    func(p *ceremonyPlatform) { p.approvePath = "//evil.example/popup" },
		"another": func(p *ceremonyPlatform) { p.approvePath = "/popup/ceremonies/c-2" },
		"type":    func(p *ceremonyPlatform) { p.viewType = "https://aflock.ai/policy/v0.3" },
	} {
		t.Run(name, func(t *testing.T) {
			isolateAgentConfig(t)
			p := newCeremonyPlatform(t)
			bend(p)
			enrollPublishAgent(t, p.URL, false)
			out, err := runAgentPublish(t, p.URL)
			require.Error(t, err)
			assert.Contains(t, out, "do not approve ceremony c-1")
			assert.NotContains(t, out, "popup/ceremonies/c-1\n", "no approve URL is printed")
			assert.NotContains(t, out, "evil.example")
			assert.Zero(t, p.polls)
		})
	}
}

func TestAgentPolicyPublish_NeverFallsBackToTheLogin(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	p.doorStatus = http.StatusNotFound
	enrollPublishAgent(t, p.URL, false)
	stubSessionKeepHome(t, p.URL)
	out, err := runAgentPublish(t, p.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not accept agent-requested publication yet")
	assert.Equal(t, 0, p.deviceHits, "a missing door never sends the agent into the human's flow")
	assert.NotContains(t, out, agentTestSecret)

	p.doorStatus = http.StatusUnauthorized
	_, err = runAgentPublish(t, p.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "re-enroll")
	stored, lerr := auth.LookupAgent(p.URL)
	require.NoError(t, lerr)
	require.NotNil(t, stored, "the door's refusal never modifies the agent store")
}

func TestAgentPolicyPublish_PendingAgentIsRefusedWithoutAsking(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	enrollPublishAgent(t, p.URL, true)
	stubSessionKeepHome(t, p.URL)
	_, err := runAgentPublish(t, p.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not active yet")
	assert.Zero(t, p.doorHits)
	assert.Zero(t, p.deviceHits)
}

func TestAgentPolicyPublish_AnEndedCeremonyIsNeverReopened(t *testing.T) {
	for _, status := range []string{"expired", "refused"} {
		t.Run(status, func(t *testing.T) {
			isolateAgentConfig(t)
			p := newCeremonyPlatform(t)
			p.statuses = []string{"pending", status}
			enrollPublishAgent(t, p.URL, false)
			_, err := runAgentPublish(t, p.URL)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "nothing was published")
			assert.Equal(t, 1, p.opens)
		})
	}
}

func TestAgentPolicyPublish_APollRejectedBearerIsMintedAgainOnce(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	p.poll401Once = true
	enrollPublishAgent(t, p.URL, false)
	out, err := runAgentPublish(t, p.URL)
	require.NoError(t, err, out)
	assert.Equal(t, 2, p.doorHits)
	assert.Equal(t, "Bearer ceremony-bearer-2", p.pollBearers[len(p.pollBearers)-1])
	assert.Equal(t, 1, p.opens)
}

// stubSessionKeepHome stores a human login without moving HOME, so the agent
// store isolateAgentConfig set up stays in place.
func stubSessionKeepHome(t *testing.T, platformURL string) {
	t.Helper()
	require.NoError(t, auth.Save(auth.Credential{PlatformURL: platformURL, Token: "human-session-token", AuthMode: auth.AuthModeToken, TenantID: "tenant-9"}))
}

func TestAgentPolicyPublish_TheRefreshCredentialNeverCrossesPlaintext(t *testing.T) {
	_, err := mintCeremonyBearer(t.Context(), "http://platform.example.com", &auth.AgentCredential{TenantID: "t", AgentID: "a", RefreshCredential: agentTestSecret})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "https")
}

func TestCeremonyApproveURL_StaysOnThePlatformOrigin(t *testing.T) {
	got, err := ceremonyApproveURL("https://platform.example.com/", "/popup/ceremonies/c-1", "c-1")
	require.NoError(t, err)
	assert.Equal(t, "https://platform.example.com/popup/ceremonies/c-1", got)
	for _, bad := range []string{"", "popup/c-1", "//evil.example/c-1", "/c-1?y", "/x#/c-1", "/a@b/c-1", `/\evil/c-1`, "/x y/c-1", "https://evil.example/c-1",
		"/popup/ceremonies/c-2", "/popup/ceremonies/xc-1", "/%2e%2e/c-1"} {
		_, err := ceremonyApproveURL("https://platform.example.com", bad, "c-1")
		assert.Error(t, err, bad)
	}
}

func TestAgentPolicyPublish_SignedWithoutAReleaseIsNotSuccess(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	p.noResult = true
	enrollPublishAgent(t, p.URL, false)
	out, err := runAgentPublish(t, p.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not name a release")
	assert.NotContains(t, out, "✓")
}

func TestAgentPolicyPublish_StopsWaitingAfterTheCeremonyExpires(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	p.statuses = []string{"pending"}
	p.expiresIn = -2 * time.Minute
	enrollPublishAgent(t, p.URL, false)
	_, err := runAgentPublish(t, p.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unconfirmed")
}
