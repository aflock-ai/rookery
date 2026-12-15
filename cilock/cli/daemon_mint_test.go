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

package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mintJWT(exp time.Time) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(map[string]any{"alg": "ES256"}) + "." + enc(map[string]any{"principal_kind": "agent", "agent_purpose": "mcp", "exp": exp.Unix()}) + ".c2ln"
}

type mintFixture struct {
	m         *enrolledMinter
	cred      *auth.AgentCredential
	exchanged []auth.AgentCredential
	resources []string
	now       time.Time
	tok       string
}

func newMintFixture() *mintFixture {
	f := &mintFixture{now: time.Unix(1_800_000_000, 0),
		cred: &auth.AgentCredential{PlatformURL: "https://platform.example", TenantID: "t-1", AgentID: "a-1", RefreshCredential: "secret-refresh"}}
	f.tok = mintJWT(f.now.Add(15 * time.Minute))
	f.m = newEnrolledMinter("https://platform.example", "https://platform.example/mcp")
	f.m.now = func() time.Time { return f.now }
	f.m.resolve = func(string) (*auth.AgentCredential, error) { return f.cred, nil }
	f.m.exchange = func(_ context.Context, _, resource string, c *auth.AgentCredential) (string, error) {
		f.exchanged = append(f.exchanged, *c)
		f.resources = append(f.resources, resource)
		return f.tok, nil
	}
	return f
}

// TestMinterExchangesTheEnrolledAgentForTheInstalledMCPOnly: the credential
// presented is the enrolled agent's (never a node's or a person's), and the
// resource is the installed platform's /mcp, fixed at construction.
func TestMinterExchangesTheEnrolledAgentForTheInstalledMCPOnly(t *testing.T) {
	f := newMintFixture()
	tok, err := f.m.MCPToken(context.Background())
	require.NoError(t, err)
	assert.Equal(t, f.tok, tok)
	require.Len(t, f.exchanged, 1)
	assert.Equal(t, "a-1", f.exchanged[0].AgentID)
	assert.Equal(t, "t-1", f.exchanged[0].TenantID)
	assert.Equal(t, []string{"https://platform.example/mcp"}, f.resources)
}

// TestMinterNamesTheCommandsAnUnenrolledAgentRuns: both commands exist in
// this binary, and the platform is named.
func TestMinterNamesTheCommandsAnUnenrolledAgentRuns(t *testing.T) {
	f := newMintFixture()
	f.m.resolve = func(string) (*auth.AgentCredential, error) { return nil, nil }
	_, err := f.m.MCPToken(context.Background())
	require.ErrorIs(t, err, cilockd.ErrNotEnrolled)
	assert.Contains(t, err.Error(), "cilock enroll agent --tenant <tenant-uuid> --platform-url https://platform.example")
	assert.Contains(t, err.Error(), "cilock pushgate init")
	assert.Empty(t, f.exchanged, "nothing is exchanged for an agent that is not enrolled")
	for _, cmd := range [][]string{{"enroll", "agent"}, {"pushgate", "init"}} {
		found, _, ferr := New().Find(cmd)
		require.NoError(t, ferr, cmd)
		assert.Equal(t, cmd[len(cmd)-1], found.Name())
	}
}

// TestMinterDoesNotCallAStoreFailureNotEnrolled: an unreadable store is an
// error to report, never the instruction to enroll a second agent.
func TestMinterDoesNotCallAStoreFailureNotEnrolled(t *testing.T) {
	f := newMintFixture()
	f.m.resolve = func(string) (*auth.AgentCredential, error) { return nil, errors.New("store is corrupt") }
	_, err := f.m.MCPToken(context.Background())
	require.Error(t, err)
	assert.NotErrorIs(t, err, cilockd.ErrNotEnrolled)
	assert.Contains(t, err.Error(), "store is corrupt")
}

// TestMinterReusesATokenUntilItIsAboutToExpire and never across a re-enrollment
// (the agent enrolled for another repository gets its own token).
func TestMinterReusesATokenUntilItIsAboutToExpire(t *testing.T) {
	f := newMintFixture()
	ctx := context.Background()
	_, _ = f.m.MCPToken(ctx)
	_, _ = f.m.MCPToken(ctx)
	assert.Len(t, f.exchanged, 1, "a fresh token is reused")

	f.now = f.now.Add(15*time.Minute - mintSkew + time.Second)
	f.tok = mintJWT(f.now.Add(15 * time.Minute))
	_, _ = f.m.MCPToken(ctx)
	assert.Len(t, f.exchanged, 2, "a token inside the skew of its exp is replaced")

	f.cred = &auth.AgentCredential{PlatformURL: "https://platform.example", TenantID: "t-1", AgentID: "a-2"}
	_, _ = f.m.MCPToken(ctx)
	assert.Len(t, f.exchanged, 3, "another enrolled agent never gets the first one's token")
	assert.Equal(t, "a-2", f.exchanged[2].AgentID)

	f.tok = "no-exp-claim"
	f.cred = &auth.AgentCredential{PlatformURL: "https://platform.example", TenantID: "t-1", AgentID: "a-3"}
	_, _ = f.m.MCPToken(ctx)
	_, _ = f.m.MCPToken(ctx)
	assert.Len(t, f.exchanged, 5, "a token naming no exp is never cached")
}

// TestOwnerMintIsWiredOnlyByWithOwnerMint: the TCP daemon's config has no
// minter; the owner path sets one, for the daemon's own uid, aimed at the
// installed platform's /mcp.
func TestOwnerMintIsWiredOnlyByWithOwnerMint(t *testing.T) {
	cfg, err := daemonConfig(nil, "https://platform.example", "test")
	require.NoError(t, err)
	assert.Nil(t, cfg.Hosted.Mint)
	assert.Empty(t, cfg.Hosted.MintUID)
	withOwnerMint(&cfg, 1234)
	require.NotNil(t, cfg.Hosted.Mint)
	assert.Equal(t, "1234", cfg.Hosted.MintUID)
	m, ok := cfg.Hosted.Mint.(*enrolledMinter)
	require.True(t, ok)
	assert.True(t, strings.HasSuffix(m.resource, "/mcp"))
	assert.Equal(t, cfg.Hosted.Endpoint, m.resource)
}

// credentialArg names an argument that would carry a credential into a tool.
var credentialArg = regexp.MustCompile(`(?i)(token|bearer|credential|secret|password|authorization|api[-_]?key|refresh)`)

// TestNoLiveToolAcceptsACredentialArgument: a deferred tool is refused whole,
// and no live tool's allow list names a flag that carries or points at a
// credential. The schema still lists such flags (the CLI's own), and the call
// refuses them (daemon_mcp_class.json "refuse"), so the only credential the
// daemon uses is the one it obtains itself (cilockd-mcp-token.md D3).
func TestNoLiveToolAcceptsACredentialArgument(t *testing.T) {
	raw, err := os.ReadFile("daemon_mcp_class.json")
	require.NoError(t, err)
	var classes map[string]struct {
		Class string   `json:"class"`
		Allow []string `json:"allow"`
	}
	require.NoError(t, json.Unmarshal(raw, &classes))
	live := 0
	for name, c := range classes {
		if c.Class != "live" {
			continue
		}
		live++
		for _, flag := range c.Allow {
			assert.False(t, credentialArg.MatchString(flag), "live tool %q allows %q", name, flag)
		}
	}
	assert.Positive(t, live)
}

// TestACancelledCallerDoesNotWaitOutAnotherExchange: while one caller's
// exchange is stuck, a second caller whose request is cancelled returns at
// once instead of queueing behind it.
func TestACancelledCallerDoesNotWaitOutAnotherExchange(t *testing.T) {
	f := newMintFixture()
	entered, release := make(chan struct{}), make(chan struct{})
	f.m.exchange = func(context.Context, string, string, *auth.AgentCredential) (string, error) {
		close(entered)
		<-release
		return f.tok, nil
	}
	first := make(chan error, 1)
	go func() { _, err := f.m.MCPToken(context.Background()); first <- err }()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := f.m.MCPToken(ctx); done <- err }()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled caller kept waiting for another caller's exchange")
	}
	close(release)
	require.NoError(t, <-first)
}

// TestCancellingTheHolderStopsItsExchange: the caller holding the lock is in
// the real exchange (mcpBearerForAgent) when its request is cancelled; the
// exchange's own request is cancelled with it, so it returns at once rather
// than when the platform answers (#25738).
func TestCancellingTheHolderStopsItsExchange(t *testing.T) {
	auth.ResetAgentExchangeCache()
	t.Cleanup(auth.ResetAgentExchangeCache)
	arrived := make(chan struct{}, 1)
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// An HTTP/1 server notices the client's disconnect only once the
		// body is read, so r.Context() would stay live until the fallback
		// (#25753).
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case arrived <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-time.After(15 * time.Second):
		}
		http.Error(w, "late", http.StatusServiceUnavailable)
	}))
	closed := false
	t.Cleanup(func() {
		if !closed {
			platform.Close()
		}
	})
	m := newEnrolledMinter(platform.URL, platform.URL+"/mcp")
	m.resolve = func(string) (*auth.AgentCredential, error) {
		return &auth.AgentCredential{PlatformURL: platform.URL, TenantID: "t-1", AgentID: "a-1", RefreshCredential: "secret-refresh"}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := m.MCPToken(ctx); done <- err }()
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("the exchange never reached the platform")
	}
	cancel()
	cancelled := time.Now()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled holder waited for its exchange to be answered")
	}
	// The platform's handler saw the disconnect too: Close waits for every
	// handler, so it returns within a second only if this one stopped.
	platform.Close()
	closed = true
	assert.Less(t, time.Since(cancelled), time.Second, "the platform's handler kept waiting after the exchange was cancelled")
}

// TestAgentMCPTokenSourceDoesNotQueueACancelledCaller: the Windows shim's
// token source, like enrolledMinter, lets a caller whose request is cancelled
// stop waiting for another caller's exchange (#25753), and a caller cancelled
// while it waited starts no exchange of its own.
func TestAgentMCPTokenSourceDoesNotQueueACancelledCaller(t *testing.T) {
	cred := &auth.AgentCredential{PlatformURL: "https://platform.example", TenantID: "t-1", AgentID: "a-1", RefreshCredential: "secret-refresh"}
	entered, release := make(chan struct{}), make(chan struct{})
	var exchanges atomic.Int32
	src := agentMCPTokenSourceWith("https://platform.example",
		func(string) (*auth.AgentCredential, error) { return cred, nil },
		func(context.Context, string, string, *auth.AgentCredential) (string, error) {
			if exchanges.Add(1) == 1 {
				close(entered)
				<-release
				return "", errors.New("the platform refused")
			}
			return mintJWT(time.Now().Add(15 * time.Minute)), nil
		})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	first := make(chan error, 1)
	go func() { _, err := src(context.Background()); first <- err }()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := src(ctx); done <- err }()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled caller kept waiting for another caller's exchange")
	}
	unblock()
	require.Error(t, <-first)
	assert.Equal(t, int32(1), exchanges.Load(), "the cancelled caller started an exchange")
	tok, err := src(context.Background())
	require.NoError(t, err)
	assert.NotEmpty(t, tok)
}
