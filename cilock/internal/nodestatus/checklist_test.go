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

//go:build unix

// jade:ring local

package nodestatus

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Enabled agents are read from their drop-ins: who, and in which workspace.
func TestAgentsFactNamesEachEnabledAgent(t *testing.T) {
	r, root := reader(t)
	f := r.Agents()
	require.Equal(t, StateAbsent, f.State)
	require.Contains(t, f.Means, "cilock node setup")

	write(t, root, "/etc/systemd/system/cilock-agent@builder.service.d/10-agent.conf",
		"[Service]\nUser=builder\nWorkingDirectory=/srv/builder\nReadWritePaths=/srv/builder\n", 0o644)
	f = r.Agents()
	require.Equal(t, StateEnabled, f.State)
	v, ok := evidence(f, "builder")
	require.True(t, ok)
	require.Equal(t, "/srv/builder", v)
}

// A drop-in directory status cannot read makes the inventory unknown: it
// is never dropped from the list or read as no agents.
func TestAgentsFactIsUnknownWhenADropInCannotBeRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a 0000 directory")
	}
	r, root := reader(t)
	write(t, root, "/etc/systemd/system/cilock-agent@builder.service.d/10-agent.conf",
		"[Service]\nUser=builder\nWorkingDirectory=/srv/builder\n", 0o644)
	hidden := write(t, root, "/etc/systemd/system/cilock-agent@other.service.d/10-agent.conf",
		"[Service]\nUser=other\n", 0o644)
	require.NoError(t, os.Chmod(filepath.Dir(hidden), 0o000))
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(hidden), 0o755) })
	require.Equal(t, StateUnknown, r.Agents().State)

	units := filepath.Join(root, "etc/systemd/system")
	require.NoError(t, os.Chmod(units, 0o000))
	t.Cleanup(func() { _ = os.Chmod(units, 0o755) })
	require.Equal(t, StateUnknown, r.Agents().State)
}

// storeWith writes an agent store holding these bytes in a node state dir.
func storeWith(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "agent"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "agent", "agent-credentials.json"), []byte(body), 0o600))
	return dir
}

const enrolledStore = `{"version":2,"agents":[{"platform_url":"https://platform.example","tenant_id":"t1",` +
	`"agent_id":"a1","refresh_credential":"r","expires_at":"2099-01-01T00:00:00Z"}]}`

// The principal fact is enrolled only for a store that holds a credential
// cilock would load and that has not expired. A store that is missing,
// empty, malformed, expired or not a plain file is never enrolled, and one
// status cannot read is unknown.
func TestPrincipalFact(t *testing.T) {
	now := time.Date(2026, 10, 22, 0, 0, 0, 0, time.UTC)
	require.Equal(t, StateAbsent, PrincipalFact(t.TempDir(), now).State)
	require.Equal(t, StateAbsent, PrincipalFact(storeWith(t, "{}"), now).State)
	require.Equal(t, StateAbsent, PrincipalFact(storeWith(t, `{"version":2,"agents":[]}`), now).State)
	require.Equal(t, StateInvalid, PrincipalFact(storeWith(t, "not json"), now).State)
	require.Equal(t, StateInvalid, PrincipalFact(storeWith(t, `{"version":2,"agents":[{"agent_id":"a1"}]}`), now).State)

	f := PrincipalFact(storeWith(t, enrolledStore), now)
	require.Equal(t, StateEnrolled, f.State)
	v, ok := evidence(f, "agent")
	require.True(t, ok)
	require.Equal(t, "a1", v)
	require.Equal(t, StateStale, PrincipalFact(storeWith(t, enrolledStore), time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)).State)

	// A directory or a symlink where the store should be is not a credential.
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "agent", "agent-credentials.json"), 0o700))
	require.Equal(t, StateUnsafe, PrincipalFact(dir, now).State)
	link := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(link, "agent"), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(storeWith(t, enrolledStore), "agent", "agent-credentials.json"),
		filepath.Join(link, "agent", "agent-credentials.json")))
	require.Equal(t, StateUnsafe, PrincipalFact(link, now).State)
	dangling := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dangling, "agent"), 0o700))
	require.NoError(t, os.Symlink("/nonexistent", filepath.Join(dangling, "agent", "agent-credentials.json")))
	require.Equal(t, StateUnsafe, PrincipalFact(dangling, now).State)

	if os.Geteuid() != 0 {
		locked := storeWith(t, enrolledStore)
		require.NoError(t, os.Chmod(filepath.Join(locked, "agent"), 0o000))
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(locked, "agent"), 0o700) })
		require.Equal(t, StateUnknown, PrincipalFact(locked, now).State)

		unreadable := storeWith(t, enrolledStore)
		require.NoError(t, os.Chmod(filepath.Join(unreadable, "agent", "agent-credentials.json"), 0o000))
		require.Equal(t, StateUnknown, PrincipalFact(unreadable, now).State)
	}
}

// The human form ends with a verdict a person can act on: how many parts
// are not in place, or ready, saying the platform was not asked.
func TestHumanEndsWithAVerdict(t *testing.T) {
	ready := []Fact{
		describe(IDTPM, StatePresent, nil), describe(IDRegistration, StateRecorded, nil),
		describe(IDAgents, StateEnabled, nil), describe(IDPrincipal, StateEnrolled, nil),
		describe(IDNodeSock, StateListening, nil),
	}
	var b bytes.Buffer
	require.NoError(t, WriteHuman(&b, ready, time.Now(), 0))
	require.Contains(t, b.String(), "Ready to launch")
	require.Contains(t, b.String(), "not asked the platform")

	notReady := append([]Fact{}, ready...)
	notReady[2] = describe(IDAgents, StateAbsent, nil)
	notReady[4] = describe(IDNodeSock, StateStale, nil)
	b.Reset()
	require.NoError(t, WriteHuman(&b, notReady, time.Now(), 0))
	require.Contains(t, b.String(), "Not ready: 2 parts are not in place")
	require.NotContains(t, b.String(), "Ready to launch")

	b.Reset()
	unread := []Fact{ready[0], ready[1], ready[2], ready[4], unknown(IDPrincipal, os.ErrPermission)}
	require.NoError(t, WriteHuman(&b, unread, time.Now(), 0))
	require.Contains(t, b.String(), "Not known")
}
