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

package nodesetup

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/ec2imds"
)

var (
	acme    = Tenant{ID: "5f0c1d2e-0000-4000-8000-000000009a12", Name: "acme"}
	staging = Tenant{ID: "81aa0000-0000-4000-8000-0000000003e1", Name: "acme-staging"}
)

func session(tenants ...Tenant) Inputs {
	return Inputs{
		SudoUser: "alice",
		Session:  &Session{PlatformURL: "https://platform.example.com", Email: "nk@example.com"},
		Tenants:  func() ([]Tenant, error) { return tenants, nil },
	}
}

// With no flags and a login that has one tenant, every default comes from
// the login and the dedicated agent account, and each says where it came from.
func TestResolveDefaultsFromTheLoginAndTheDedicatedAgent(t *testing.T) {
	d, err := Resolve(session(acme))
	require.NoError(t, err)
	require.Equal(t, Choice{"https://platform.example.com", FromLogin}, d.Platform)
	require.Equal(t, Choice{acme.ID, FromLogin}, d.Tenant)
	require.Equal(t, "acme", d.TenantName)
	require.Equal(t, Choice{DefaultAgent, FromDefault}, d.Agent)
	require.Equal(t, Choice{"/srv/" + DefaultAgent, FromDefault}, d.Workspace)
}

// No login at all: the platform default is used and the tenant is a flag.
func TestResolvePlatformDefaultsWithoutALogin(t *testing.T) {
	d, err := Resolve(Inputs{SudoUser: "alice", Tenant: acme.ID})
	require.NoError(t, err)
	require.Equal(t, Choice{DefaultPlatformURL, FromDefault}, d.Platform)
	require.Equal(t, Choice{acme.ID, FromFlag}, d.Tenant)
}

// Every flag wins over the login and the default.
func TestResolveFlagsWin(t *testing.T) {
	in := session(acme, staging)
	in.Platform, in.Tenant, in.Agent, in.Workspace = "https://other.example.com", staging.ID, "ci-agent", "/srv/build"
	d, err := Resolve(in)
	require.NoError(t, err)
	require.Equal(t, Choice{"https://other.example.com", FromFlag}, d.Platform)
	require.Equal(t, Choice{staging.ID, FromFlag}, d.Tenant)
	require.Equal(t, "acme-staging", d.TenantName, "a flagged tenant the login knows is named")
	require.Equal(t, Choice{"ci-agent", FromFlag}, d.Agent)
	require.Equal(t, Choice{"/srv/build", FromFlag}, d.Workspace)
}

// A rerun reuses what the host already has, not the defaults.
func TestResolveRerunReusesWhatIsConfigured(t *testing.T) {
	in := session(acme, staging)
	in.Configured = Configured{TenantID: staging.ID, Agent: "builder", Workspace: "/srv/builder"}
	d, err := Resolve(in)
	require.NoError(t, err)
	require.Equal(t, Choice{staging.ID, FromConfigured}, d.Tenant)
	require.Equal(t, Choice{"builder", FromConfigured}, d.Agent)
	require.Equal(t, Choice{"/srv/builder", FromConfigured}, d.Workspace)

	in.Tenant = acme.ID
	_, err = Resolve(in)
	require.ErrorContains(t, err, "already registered in tenant "+staging.ID)
}

func TestResolveRefusesWithoutALoginOrATenant(t *testing.T) {
	_, err := Resolve(Inputs{SudoUser: "alice"})
	require.ErrorIs(t, err, ErrNoTenant)
	require.ErrorContains(t, err, "alice has no cilock login")
	require.ErrorContains(t, err, "cilock login")
	require.ErrorContains(t, err, "--tenant")

	// Run as root directly, there is no one's login to read.
	_, err = Resolve(Inputs{})
	require.ErrorIs(t, err, ErrNoTenant)
	require.ErrorContains(t, err, "--tenant")
}

// Several tenants: a terminal picks one, without one it stops and names
// every choice as a command. It never guesses.
func TestResolveSeveralTenantsNeedsAChoice(t *testing.T) {
	in := session(acme, staging)
	_, err := Resolve(in)
	require.ErrorIs(t, err, ErrNoTenant)
	for _, want := range []string{"2 tenants", "no terminal", "--tenant " + acme.ID, "(acme)", "--tenant " + staging.ID, "(acme-staging)"} {
		require.ErrorContains(t, err, want)
	}

	in.TTY = true
	in.Pick = func(ts []Tenant) (Tenant, error) { return ts[1], nil }
	d, err := Resolve(in)
	require.NoError(t, err)
	require.Equal(t, Choice{staging.ID, FromPicked}, d.Tenant)

	in.Pick = func([]Tenant) (Tenant, error) { return Tenant{}, errors.New("interrupted") }
	_, err = Resolve(in)
	require.ErrorContains(t, err, "interrupted")

	in.Pick = func([]Tenant) (Tenant, error) { return Tenant{ID: "not-listed"}, nil }
	_, err = Resolve(in)
	require.Error(t, err, "a pick outside the list is refused")
}

func TestResolveRefusesWhenTheLoginCannotNameATenant(t *testing.T) {
	in := session()
	_, err := Resolve(in)
	require.ErrorIs(t, err, ErrNoTenant)
	require.ErrorContains(t, err, "no tenants")

	in.Tenants = func() ([]Tenant, error) { return nil, errors.New("platform unreachable") }
	_, err = Resolve(in)
	require.ErrorIs(t, err, ErrNoTenant)
	require.ErrorContains(t, err, "platform unreachable")
	require.ErrorContains(t, err, "--tenant")
}

// The agent is never the person who ran sudo, root, or a system name.
func TestResolveRefusesAHumanOrPrivilegedAgent(t *testing.T) {
	for _, bad := range []string{"alice", "root", "", "Bad Name", "../x", "cilock-node", "cilockd"} {
		in := session(acme)
		in.Agent = bad
		if bad == "" {
			continue // empty means the default
		}
		_, err := Resolve(in)
		require.Error(t, err, "%q", bad)
	}
	in := session(acme)
	in.Workspace = "relative/path"
	_, err := Resolve(in)
	require.ErrorContains(t, err, "absolute")
}

// A workspace's tenant is its tag's, and the instance id rides along for the
// platform to verify. The tag never mixes with another source.
func TestResolveTakesAWorkspacesTenantFromItsTag(t *testing.T) {
	tag := &ec2imds.Identity{TenantID: acme.ID, InstanceID: "i-053c359ab31c43198"}
	d, err := Resolve(Inputs{EC2: tag})
	require.NoError(t, err)
	require.Equal(t, Choice{acme.ID, FromEC2Tag}, d.Tenant)
	require.Equal(t, "i-053c359ab31c43198", d.AWSInstanceID)

	// It wins over a login's single tenant: the tag is what the platform checks.
	in := session(staging)
	in.EC2 = tag
	d, err = Resolve(in)
	require.NoError(t, err)
	require.Equal(t, acme.ID, d.Tenant.Value)

	_, err = Resolve(Inputs{EC2: tag, Tenant: staging.ID})
	require.ErrorIs(t, err, ErrNoTenant, "--tenant beside the tag names the tenant twice")

	_, err = Resolve(Inputs{EC2: tag, Configured: Configured{TenantID: staging.ID}})
	require.ErrorContains(t, err, "already registered in tenant "+staging.ID)

	_, err = Resolve(Inputs{EC2: &ec2imds.Identity{TenantID: acme.ID}})
	require.ErrorIs(t, err, ErrNoTenant, "a tag read with no instance id is refused")

	d, err = Resolve(Inputs{Tenant: acme.ID})
	require.NoError(t, err)
	require.Empty(t, d.AWSInstanceID, "a node that is not a workspace claims no instance")
}
