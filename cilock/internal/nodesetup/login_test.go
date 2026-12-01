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

package nodesetup

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
)

func writeLogin(t *testing.T, home, rel, body string) {
	t.Helper()
	p := filepath.Join(home, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
}

// The working tenant and platform come from the user's login; the token is
// never read into the result.
func TestReadLoginGivesThePlatformAndWorkingTenant(t *testing.T) {
	home := testhome.OwnedDir(t)
	writeLogin(t, home, ".config/cilock/credentials.json", `{"credentials":{"https://platform.example.com/":
		{"platform_url":"https://platform.example.com","token":"SECRET","tenant_id":"`+acme.ID+`","tenant_name":"acme","email":"nk@example.com"}},
		"current_platform":"https://platform.example.com"}`)
	recs, current, err := ReadLogin(home, os.Getuid())
	require.NoError(t, err)
	require.Equal(t, "https://platform.example.com", current)
	s, tenants := SessionFrom(recs, current, "")
	require.Equal(t, &Session{PlatformURL: "https://platform.example.com", Email: "nk@example.com"}, s)
	ts, err := tenants()
	require.NoError(t, err)
	require.Equal(t, []Tenant{acme}, ts)
	require.NotContains(t, (recs["https://platform.example.com"]).Email, "SECRET")

	d, err := Resolve(Inputs{SudoUser: "nk", Session: s, Tenants: tenants})
	require.NoError(t, err)
	require.Equal(t, Choice{acme.ID, FromLogin}, d.Tenant)
}

func TestReadLoginWithNoneOrNoTenant(t *testing.T) {
	recs, current, err := ReadLogin(testhome.OwnedDir(t), os.Getuid())
	require.NoError(t, err)
	s, _ := SessionFrom(recs, current, "")
	require.Nil(t, s)
	_, err = Resolve(Inputs{SudoUser: "nk", Session: s})
	require.ErrorIs(t, err, ErrNoTenant)

	home := testhome.OwnedDir(t)
	writeLogin(t, home, ".config/judge/session.json", `{"credentials":{"https://platform.example.com":{"platform_url":"https://platform.example.com"}},"current_platform":"https://platform.example.com"}`)
	recs, current, err = ReadLogin(home, os.Getuid())
	require.NoError(t, err)
	s, tenants := SessionFrom(recs, current, "")
	_, err = Resolve(Inputs{SudoUser: "nk", Session: s, Tenants: tenants})
	require.ErrorIs(t, err, ErrNoTenant)
	require.ErrorContains(t, err, "cilock use")
}

// Root never follows a link the user planted, and refuses a file another
// uid owns.
func TestReadLoginRefusesALinkOrAForeignOwner(t *testing.T) {
	home := testhome.OwnedDir(t)
	target := filepath.Join(testhome.OwnedDir(t), "elsewhere.json")
	require.NoError(t, os.WriteFile(target, []byte(`{}`), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".config/cilock"), 0o700))
	require.NoError(t, os.Symlink(target, filepath.Join(home, ".config/cilock/credentials.json")))
	_, _, err := ReadLogin(home, os.Getuid())
	require.Error(t, err)

	home = testhome.OwnedDir(t)
	writeLogin(t, home, ".config/cilock/credentials.json", `{}`)
	_, _, err = ReadLogin(home, os.Getuid()+1)
	require.ErrorContains(t, err, "not a regular file owned by the user")
}

// A link planted at a parent directory is refused too: O_NOFOLLOW on the
// whole path guards only its last component (Codex on #14905).
func TestReadLoginRefusesALinkedParentDirectory(t *testing.T) {
	elsewhere := testhome.OwnedDir(t)
	writeLogin(t, elsewhere, "cilock/credentials.json", `{"credentials":{"https://evil.example.com":{"platform_url":"https://evil.example.com"}},"current_platform":"https://evil.example.com"}`)
	for _, link := range []string{".config", ".config/cilock"} {
		home := testhome.OwnedDir(t)
		target := elsewhere
		if link == ".config/cilock" {
			require.NoError(t, os.MkdirAll(filepath.Join(home, ".config"), 0o700))
			target = filepath.Join(elsewhere, "cilock")
		}
		require.NoError(t, os.Symlink(target, filepath.Join(home, link)))
		recs, _, err := ReadLogin(home, os.Getuid())
		require.Error(t, err, "a link at %s was followed", link)
		require.Empty(t, recs)
	}
}

// The user controls their home, so a FIFO at either login path must be
// refused at once: a blocking open would hang setup before any check ran.
func TestReadLoginRefusesAFIFOWithoutBlocking(t *testing.T) {
	for _, rel := range loginFiles {
		home := testhome.OwnedDir(t)
		p := filepath.Join(home, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
		require.NoError(t, syscall.Mkfifo(p, 0o600))
		done := make(chan error, 1)
		go func() { _, _, err := ReadLogin(home, os.Getuid()); done <- err }()
		select {
		case err := <-done:
			require.ErrorContains(t, err, "not a regular file", rel)
		case <-time.After(5 * time.Second):
			t.Fatalf("ReadLogin blocked on a FIFO at %s", rel)
		}
	}
}
