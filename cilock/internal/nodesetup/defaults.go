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

// Package nodesetup is `cilock node setup`: one root command that takes a
// Linux host to a serving ALPS 2 node. This file decides what setup will use
// when no flag says: the platform, the tenant, the agent account and its
// workspace. Every choice records where it came from, so the transcript can
// show it and a flag can override it.
package nodesetup

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/ec2imds"
)

// DefaultPlatformURL is used when no flag and no login name a platform.
var DefaultPlatformURL = config.DefaultPlatformURL

// DefaultAgent is the dedicated account setup creates for the agent. It is
// never the person who ran sudo: a human account holds credentials, groups
// and files the boundary must not reach.
const DefaultAgent = "cilock-agent"

// Where a choice came from.
const (
	FromFlag       = "flag"
	FromConfigured = "already configured on this host"
	FromLogin      = "login"
	FromPicked     = "picked"
	FromDefault    = "default"
	FromEC2Tag     = "this instance's pushgate:tenant tag"
)

// ErrNoTenant is every refusal to choose a tenant. Setup never guesses one.
var ErrNoTenant = errors.New("no tenant to look this TPM up in")

// Tenant is one tenant the invoking user's login can see.
type Tenant struct{ ID, Name string }

// Session is the invoking user's cilock login, read only. Nothing from it is
// copied into root's or the node's state.
type Session struct{ PlatformURL, Email string }

// Configured is what an earlier setup left on this host. A rerun reuses it.
type Configured struct{ TenantID, Agent, Workspace string }

// Inputs is everything Resolve decides from. Flags are the four strings at
// the top; empty means "no flag".
type Inputs struct {
	Platform, Tenant, Agent, Workspace string
	// EKType is --ek-type, "" to let the TPM's certificates choose.
	EKType string

	// SudoUser is $SUDO_USER: whose login supplies the defaults. Empty when
	// root ran setup directly, which leaves no login to read.
	SudoUser string
	// Session is SudoUser's login, nil when there is none.
	Session *Session
	// Tenants lists the tenants Session can see.
	Tenants func() ([]Tenant, error)

	Configured Configured
	// EC2 is what --tenant-from-ec2-tag read over IMDSv2: a Pushgate compute
	// workspace's tenant tag and instance id (pushgate-compute/c6c.md). Nil
	// when the flag is off.
	EC2 *ec2imds.Identity
	// TTY says a person can answer a pick list on this terminal.
	TTY  bool
	Pick func([]Tenant) (Tenant, error)
}

// Choice is one resolved value and where it came from.
type Choice struct{ Value, From string }

// Defaults is what setup will use.
type Defaults struct {
	Platform   Choice
	Tenant     Choice
	TenantName string
	Agent      Choice
	Workspace  Choice
	// EKType is --ek-type, handed to enroll so the EK the node account
	// presents is the one root read for approval; "" lets both choose
	// from the same TPM's certificates.
	EKType string
	// AWSInstanceID is a workspace's own instance id, sent with the approval
	// request so the platform verifies the EK through the tagged tenant's
	// role before the approval can open. "" for any other node.
	AWSInstanceID string
}

// Resolve decides the defaults or refuses with the exact next command. The
// tenant is never an authority here: it only says where to look up this
// TPM's approval, and the passkey approval is what admits the node. Taking
// it from the invoking user's login is therefore safe; guessing it is not,
// because a wrong guess sends the approval link to the wrong organization.
func Resolve(in Inputs) (Defaults, error) {
	var d Defaults
	d.Platform = pick(in.Platform, "", sessionPlatform(in.Session), DefaultPlatformURL)

	tenant, name, err := resolveTenant(in)
	if err != nil {
		return Defaults{}, err
	}
	d.Tenant, d.TenantName = tenant, name
	d.EKType = in.EKType
	if in.EC2 != nil {
		d.AWSInstanceID = in.EC2.InstanceID
	}

	d.Agent = pick(in.Agent, in.Configured.Agent, "", DefaultAgent)
	if err := checkAgent(d.Agent.Value, in.SudoUser); err != nil {
		return Defaults{}, err
	}
	d.Workspace = pick(in.Workspace, in.Configured.Workspace, "", "/srv/"+d.Agent.Value)
	if ws := d.Workspace.Value; !path.IsAbs(ws) || path.Clean(ws) != ws || ws == "/" {
		return Defaults{}, fmt.Errorf("workspace %q: want a clean absolute path below /", ws)
	}
	return d, nil
}

// pick is the first non-empty of flag, configured, login and default.
func pick(flag, configured, login, def string) Choice {
	switch {
	case flag != "":
		return Choice{flag, FromFlag}
	case configured != "":
		return Choice{configured, FromConfigured}
	case login != "":
		return Choice{login, FromLogin}
	}
	return Choice{def, FromDefault}
}

func sessionPlatform(s *Session) string {
	if s == nil {
		return ""
	}
	return s.PlatformURL
}

func resolveTenant(in Inputs) (Choice, string, error) {
	who := in.SudoUser
	if who == "" {
		who = "the user who ran sudo"
	}
	configured := in.Configured.TenantID
	if in.EC2 != nil {
		return tenantFromTag(in, configured)
	}
	if in.Tenant != "" && configured != "" && in.Tenant != configured {
		return Choice{}, "", fmt.Errorf("this node is already registered in tenant %s; --tenant %s would need a new registration: "+
			"moving a node between tenants needs cilock node uninstall --purge first", configured, in.Tenant)
	}
	switch {
	case in.Tenant != "":
		return Choice{in.Tenant, FromFlag}, nameOf(in, in.Tenant), nil
	case configured != "":
		return Choice{configured, FromConfigured}, nameOf(in, configured), nil
	case in.Session == nil || in.Tenants == nil:
		return Choice{}, "", fmt.Errorf("%w: %s has no cilock login on this host. Either:\n"+
			"  cilock login                       (as %s, then rerun)\n"+
			"  sudo cilock node setup --tenant <tenant-id>", ErrNoTenant, who, who)
	}
	return chooseFromLogin(in, who)
}

// tenantFromTag is the tenant a workspace's tag names. It never mixes with
// another source: --tenant beside it, or a node already registered in another
// tenant, is refused.
func tenantFromTag(in Inputs, configured string) (Choice, string, error) {
	tag := in.EC2.TenantID
	switch {
	case in.Tenant != "":
		return Choice{}, "", fmt.Errorf("%w: --tenant and --tenant-from-ec2-tag name the tenant twice; use one", ErrNoTenant)
	case tag == "" || in.EC2.InstanceID == "":
		return Choice{}, "", fmt.Errorf("%w: the instance metadata named no tenant or no instance", ErrNoTenant)
	case configured != "" && configured != tag:
		return Choice{}, "", fmt.Errorf("this node is already registered in tenant %s, and its tag names %s: "+
			"moving a node between tenants needs cilock node uninstall --purge first", configured, tag)
	}
	return Choice{tag, FromEC2Tag}, nameOf(in, tag), nil
}

// chooseFromLogin picks the tenant from the ones the invoking user's login
// can see: the only one, or the one a person picks on a terminal.
func chooseFromLogin(in Inputs, who string) (Choice, string, error) {
	tenants, err := in.Tenants()
	if err != nil {
		return Choice{}, "", fmt.Errorf("%w: could not list %s's tenants (%v). Rerun with sudo cilock node setup --tenant <tenant-id>",
			ErrNoTenant, who, err)
	}
	switch {
	case len(tenants) == 0:
		return Choice{}, "", fmt.Errorf("%w: %s's login has no tenants. Ask an owner to invite you, or rerun with --tenant <tenant-id>", ErrNoTenant, who)
	case len(tenants) == 1:
		return Choice{tenants[0].ID, FromLogin}, tenants[0].Name, nil
	case !in.TTY || in.Pick == nil:
		var b strings.Builder
		fmt.Fprintf(&b, "%v: %s's login has %d tenants and there is no terminal to pick one on. Rerun with one:", ErrNoTenant, who, len(tenants))
		for _, t := range tenants {
			fmt.Fprintf(&b, "\n  sudo cilock node setup --tenant %s   (%s)", t.ID, t.Name)
		}
		return Choice{}, "", &tenantError{msg: b.String()}
	}
	got, err := in.Pick(tenants)
	if err != nil {
		return Choice{}, "", fmt.Errorf("choosing a tenant: %w", err)
	}
	for _, t := range tenants {
		if t == got {
			return Choice{t.ID, FromPicked}, t.Name, nil
		}
	}
	return Choice{}, "", fmt.Errorf("%w: the pick %q is not one of the listed tenants", ErrNoTenant, got.ID)
}

// tenantError carries a multi-line refusal and still matches ErrNoTenant.
type tenantError struct{ msg string }

func (e *tenantError) Error() string { return e.msg }
func (e *tenantError) Unwrap() error { return ErrNoTenant }

// nameOf names a tenant the login can see, or returns "" without failing:
// a flagged or configured tenant needs no login.
func nameOf(in Inputs, id string) string {
	if in.Session == nil || in.Tenants == nil {
		return ""
	}
	ts, err := in.Tenants()
	if err != nil {
		return ""
	}
	for _, t := range ts {
		if t.ID == id {
			return t.Name
		}
	}
	return ""
}

// agentName is what useradd and the unit's %i accept (nodeunit's instance
// rule).
var agentName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// reserved are accounts the boundary itself uses or that are never an agent.
var reserved = map[string]bool{"root": true, "cilock-node": true, "cilock-noagent": true, "cilockd": true, "nobody": true}

// checkAgent refuses an agent that is the invoking person or a reserved
// account. Group membership and uid are checked when the account exists, by
// the same rule enable-agent applies.
func checkAgent(name, sudoUser string) error {
	switch {
	case !agentName.MatchString(name):
		return fmt.Errorf("agent account %q: want a lowercase account name of at most 32 characters", name)
	case reserved[name]:
		return fmt.Errorf("agent account %s is reserved; name a dedicated account with --agent", name)
	case sudoUser != "" && name == sudoUser:
		return fmt.Errorf("agent account %s is the person running setup; the agent must be a dedicated account, never a human one. "+
			"Drop --agent to use %s", name, DefaultAgent)
	}
	return nil
}
