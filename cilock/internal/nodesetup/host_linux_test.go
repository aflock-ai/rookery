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

//go:build linux

// jade:ring local

package nodesetup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
)

// ekDER stands in for the EK SPKI; setup only hashes it and hands it on.
var ekDER = []byte("test EK SubjectPublicKeyInfo")

// fakeHost is a root host under a temp dir. Commands are recorded; `install
// -d` makes the directory and useradd adds the account, so later phases see
// what a real host would. Nothing runs as root on the test machine.
type fakeHost struct {
	nodeinstall.Host
	calls  []string
	users  map[string]*user.User
	groups map[string][]string
	fail   map[string]bool
	// failCall fails one exact command line, where fail fails a whole tool.
	failCall map[string]bool
	// show is what `systemctl show` answers for a unit, by unit name.
	show map[string]string
	// enrolls counts node enroll runs; each writes the registration.
	enrolls int
}

func newHost(t *testing.T) *fakeHost {
	t.Helper()
	root := testhome.OwnedDir(t)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "dev"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "var/lib"), 0o755)) // as on a real host
	require.NoError(t, os.WriteFile(filepath.Join(root, "dev/tpmrm0"), nil, 0o600))
	self := filepath.Join(testhome.OwnedDir(t), "cilock")
	require.NoError(t, os.WriteFile(self, []byte("binary"), 0o755))
	f := &fakeHost{users: map[string]*user.User{}, groups: map[string][]string{}, fail: map[string]bool{},
		failCall: map[string]bool{}, show: map[string]string{}}
	nextUID := 1500
	f.Host = nodeinstall.Host{
		Root: root, Euid: 0, Self: self,
		Run: func(name string, args ...string) ([]byte, error) {
			call := strings.Join(append([]string{name}, args...), " ")
			f.calls = append(f.calls, call)
			if f.fail[name] || f.failCall[call] {
				return []byte(name + " failed"), exec.Command("false").Run()
			}
			switch name {
			case "systemd-detect-virt":
				return []byte("none\n"), exec.Command("false").Run()
			case "systemctl":
				if args[0] == "show" {
					return []byte(f.show[args[len(args)-1]]), nil
				}
				return []byte("systemd 255 (255.4)\n"), nil
			case "pkaction":
				return []byte("pkaction version 124\n"), nil
			case "useradd":
				n := args[len(args)-1]
				f.users[n] = &user.User{Username: n, Uid: itoa(nextUID), Gid: itoa(nextUID), HomeDir: "/home/" + n}
				f.groups[n] = []string{n}
				nextUID++
			case "usermod":
				n := args[len(args)-1]
				f.groups[n] = append(f.groups[n], args[len(args)-2])
			case "install":
				return nil, fakeInstall(root, args)
			case "runuser":
				if slices.Contains(args, "enroll") {
					f.enrolls++
					return nil, fakeEnroll(root, args)
				}
				if i := slices.Index(args, "install"); i >= 0 {
					return nil, fakeInstall(root, args[i+1:])
				}
				if i := slices.Index(args, "mv"); i >= 0 {
					return nil, os.Rename(filepath.Join(root, args[len(args)-2]), filepath.Join(root, args[len(args)-1]))
				}
			}
			return nil, nil
		},
		LookupUser: func(name string) (*user.User, error) {
			if u, ok := f.users[name]; ok {
				return u, nil
			}
			return nil, user.UnknownUserError(name)
		},
		UserGroups: func(u *user.User) ([]string, error) { return f.groups[u.Username], nil },
		DeviceOf: func(string) (nodeinstall.Device, error) {
			return nodeinstall.Device{Char: true, GID: 113, Group: "tss", Perm: 0o660}, nil
		},
		OwnerOf: func(p string) (int, error) {
			for _, u := range f.users {
				if strings.HasSuffix(p, "/srv/"+u.Username) {
					return atoi(u.Uid), nil
				}
			}
			return 0, nil
		},
	}
	return f
}

// fakeInstall does what install does under the host root: `-d` makes the
// directory, otherwise it copies the source to the destination; either takes
// the -m mode asked for. Ownership is only recorded.
func fakeInstall(root string, args []string) error {
	dst := filepath.Join(root, args[len(args)-1])
	if err := fakeInstallTarget(root, dst, args); err != nil {
		return err
	}
	if i := slices.Index(args, "-m"); i >= 0 {
		mode, err := strconv.ParseUint(args[i+1], 8, 32)
		if err != nil {
			return err
		}
		return os.Chmod(dst, os.FileMode(mode))
	}
	return nil
}

// fakeInstallTarget makes dst: a directory for -d, else a copy of the source.
func fakeInstallTarget(root, dst string, args []string) error {
	if slices.Contains(args, "-d") {
		return os.MkdirAll(dst, 0o750)
	}
	b, err := os.ReadFile(filepath.Join(root, args[len(args)-2])) // #nosec G304 -- test fixture under a temp root
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o600)
}

// fakeEnroll writes the registration node enroll would, for --tenant.
func fakeEnroll(root string, args []string) error {
	tenant := args[slices.Index(args, "--tenant")+1]
	b := []byte(`{"tenant_id":"` + tenant + `","registration_gitoid":"gitoid:blob:sha256:reg"}`)
	return os.WriteFile(filepath.Join(root, NodeStateDir, "node.json"), b, 0o600)
}

func itoa(i int) string { return strconv.Itoa(i) }

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func defaults() Defaults {
	return Defaults{
		Platform: Choice{"https://platform.example.com", FromLogin}, Tenant: Choice{acme.ID, FromLogin}, TenantName: "acme",
		Agent: Choice{DefaultAgent, FromDefault}, Workspace: Choice{"/srv/" + DefaultAgent, FromDefault},
	}
}

func runSetup(t *testing.T, f *fakeHost, d Defaults) (string, error) {
	t.Helper()
	return runWith(t, f, d, &fakeApprover{})
}

func runWith(t *testing.T, f *fakeHost, d Defaults, a *fakeApprover) (string, error) {
	t.Helper()
	var out bytes.Buffer
	t.Setenv("CILOCK_STATE_DIR", testhome.OwnedDir(t)) // restored after: setup points it at root's store
	verify := a.verify
	if verify == nil {
		verify = notRecorded
	}
	env := Env{Ctx: context.Background(), Host: f.Host, Out: &out, ReadEK: func() (EK, error) { return EK{PublicDER: ekDER}, nil },
		Approve: a.wait, Activate: a.activate, Verify: verify}
	err := RunHost(env, d)
	return out.String(), err
}

// With no flags: the boundary is installed, the node's directories exist,
// a dedicated cilock-agent account and its workspace are made and enabled,
// and the approver gets the digest, its ends to compare, and a code to type.
func TestRunHostTakesAFreshHostToARegisteredNode(t *testing.T) {
	f := newHost(t)
	out, err := runSetup(t, f, defaults())
	require.NoError(t, err)
	for _, want := range []string{
		"install -d -m 0700 -o cilockd -g " + f.users["cilockd"].Gid + " /var/lib/cilockd/node",
		"install -d -m 0755 -o cilockd -g " + f.users["cilockd"].Gid + " /run/cilockd",
		"useradd --create-home --user-group --shell /usr/sbin/nologin cilock-agent",
		"install -d -m 0750 -o cilock-agent -g " + f.users[DefaultAgent].Gid + " /srv/cilock-agent",
	} {
		require.Contains(t, f.calls, want)
	}
	tpmGrant := "usermod --append --groups tss " + nodeunit.NodeUser
	require.Contains(t, f.calls, tpmGrant, "the node account can open the TPM (#15156)")
	for _, c := range f.calls {
		require.False(t, strings.HasPrefix(c, "usermod") && c != tpmGrant, "setup gave an account a standing group other than the node's TPM group: %s", c)
		// Only the node account runs anything: the doctor's polkit probes,
		// the enroll command and the principal hand-off.
		asNode := strings.HasPrefix(c, "runuser -u cilockd -- systemd-run --no-ask-password") ||
			strings.HasPrefix(c, "runuser -u cilockd -- systemctl --no-ask-password ") ||
			strings.HasPrefix(c, "runuser -u cilockd -- env CILOCK_EXPERIMENTAL_NODE=1 /usr/libexec/cilockd/cilock node enroll ") ||
			strings.HasPrefix(c, "runuser -u cilockd -- install ") ||
			strings.HasPrefix(c, "runuser -u cilockd -- mv -f "+NodeStateDir+"/agent/")
		require.False(t, (strings.HasPrefix(c, "runuser") && !asNode) || strings.HasPrefix(c, "su "), "setup ran something as another user: %s", c)
	}
	require.Equal(t, 1, f.enrolls)
	_, err = os.Stat(filepath.Join(f.Root, "/etc/systemd/system/cilock-agent@cilock-agent.service.d/10-agent.conf"))
	require.NoError(t, err, "the agent's drop-in is written")
	for _, want := range []string{"acme (" + acme.ID + ")", "(login; --tenant)", "cilock-agent", groupHex(ekHex())[:14], "first " + ekHex()[:8] + ", last " + ekHex()[56:],
		"WDJB-MJHT", "https://platform.example.com/auth/node-approve and type the code", "approved in acme", "the passkey approval is the authority"} {
		require.Contains(t, out, want)
	}
}

// A rerun with everything in place changes nothing and succeeds: the
// platform says the registration is live and the principal accepted, so no
// approval is asked for, nothing is enrolled or handed off, and the node
// is started (#15242).
func TestRunHostIsSafeToRepeat(t *testing.T) {
	f := newHost(t)
	_, err := runSetup(t, f, defaults())
	require.NoError(t, err)
	f.calls = nil
	a := &fakeApprover{verify: liveNode}
	out, err := runWith(t, f, defaults(), a)
	require.NoError(t, err)
	require.Zero(t, a.calls, "a rerun on a live node opened an approval")
	require.Equal(t, 1, f.enrolls, "a rerun enrolled again")
	for _, c := range f.calls {
		require.False(t, strings.HasPrefix(c, "useradd"), "a rerun created an account again: %s", c)
		require.False(t, strings.Contains(c, HandoffDir), "a rerun handed the principal off again: %s", c)
	}
	require.Contains(t, f.calls, "systemctl enable --now "+nodeunit.ServeUnitName, "the node is started")
	require.Contains(t, out, "already approved: registration gitoid:blob:sha256:reg live in acme ("+acme.ID+"), agent principal agent-7")
	require.NotContains(t, out, "Code ")
}

// An existing agent account in a privileged group is refused, nothing is
// enabled for it, and the message says setup never uses such an account.
func TestRunHostRefusesAnExistingPrivilegedAgent(t *testing.T) {
	f := newHost(t)
	f.users[DefaultAgent] = &user.User{Username: DefaultAgent, Uid: "1500", Gid: "1500"}
	f.groups[DefaultAgent] = []string{DefaultAgent, "docker"}
	_, err := runSetup(t, f, defaults())
	require.ErrorContains(t, err, "group docker")
	require.ErrorContains(t, err, "never uses a human or privileged account")
	_, statErr := os.Stat(filepath.Join(f.Root, "/etc/systemd/system/cilock-agent@cilock-agent.service.d/10-agent.conf"))
	require.True(t, os.IsNotExist(statErr), "a privileged agent was enabled")
}

// An existing agent whose primary group is not named after it (useradd -N)
// gets its workspace with its own primary gid, never a group named after
// the account that may not exist.
func TestRunHostMakesTheWorkspaceWithTheAgentsPrimaryGroup(t *testing.T) {
	f := newHost(t)
	f.users[DefaultAgent] = &user.User{Username: DefaultAgent, Uid: "1500", Gid: "100"}
	f.groups[DefaultAgent] = []string{"users"}
	_, err := runSetup(t, f, defaults())
	require.NoError(t, err)
	require.Contains(t, f.calls, "install -d -m 0750 -o cilock-agent -g 100 /srv/cilock-agent")

	f = newHost(t)
	_, err = runSetup(t, f, defaults())
	require.NoError(t, err)
	require.Contains(t, f.calls, "install -d -m 0750 -o cilock-agent -g "+f.users[DefaultAgent].Gid+" /srv/cilock-agent")
}

// Root creates a directory only under ancestors nobody else can change: a
// symlinked ancestor, one the agent owns, or one others can write is
// refused before any install -d runs, because whoever controls an ancestor
// can swap it for a symlink between the check and root's mkdir.
func TestRunHostRefusesAWorkspaceUnderAnAncestorOthersControl(t *testing.T) {
	cases := map[string]func(t *testing.T, f *fakeHost) string{
		"symlinked ancestor": func(t *testing.T, f *fakeHost) string {
			require.NoError(t, os.MkdirAll(filepath.Join(f.Root, "etc"), 0o755))
			require.NoError(t, os.Symlink(filepath.Join(f.Root, "etc"), filepath.Join(f.Root, "srv")))
			return "/srv/ws"
		},
		"ancestor the agent owns": func(t *testing.T, f *fakeHost) string {
			require.NoError(t, os.MkdirAll(filepath.Join(f.Root, "srv", DefaultAgent), 0o755))
			return "/srv/" + DefaultAgent + "/ws"
		},
		"ancestor others can write": func(t *testing.T, f *fakeHost) string {
			require.NoError(t, os.MkdirAll(filepath.Join(f.Root, "shared"), 0o755))
			require.NoError(t, os.Chmod(filepath.Join(f.Root, "shared"), 0o777))
			return "/shared/ws"
		},
	}
	for name, arrange := range cases {
		t.Run(name, func(t *testing.T) {
			f := newHost(t)
			d := defaults()
			d.Workspace = Choice{arrange(t, f), FromFlag}
			_, err := runSetup(t, f, d)
			require.ErrorContains(t, err, "not a root-owned directory only root can change")
			for _, c := range f.calls {
				require.False(t, strings.HasPrefix(c, "install -d -m 0750"), "root created the workspace anyway: %s", c)
			}
		})
	}
}

func TestRunHostRefusesWithoutRootOrATPM(t *testing.T) {
	f := newHost(t)
	f.Euid = 1000
	_, err := runSetup(t, f, defaults())
	require.ErrorContains(t, err, "must run as root")
	require.Empty(t, f.calls)

	f = newHost(t)
	require.NoError(t, os.Remove(filepath.Join(f.Root, "dev/tpmrm0")))
	_, err = runSetup(t, f, defaults())
	require.ErrorIs(t, err, ErrNoTPM)
	for _, c := range f.calls {
		require.False(t, strings.HasPrefix(c, "useradd"), "accounts were made on a host with no TPM: %s", c)
	}
}

func TestRunHostStopsWhenTheEKCannotBeRead(t *testing.T) {
	f := newHost(t)
	var out bytes.Buffer
	a := &fakeApprover{}
	err := RunHost(Env{Ctx: context.Background(), Host: f.Host, Out: &out, Approve: a.wait, Verify: notRecorded,
		ReadEK: func() (EK, error) { return EK{}, errors.New("tpm busy") }}, defaults())
	require.ErrorContains(t, err, "tpm busy")
	require.Zero(t, a.calls, "no approval is asked for without an EK")
}

// Setup records the agent's home as its own to remove only when useradd made it: a home that was
// already there may be a person's, and useradd --create-home reuses it.
func TestRunHostRecordsTheAgentHomeOnlyWhenItMadeIt(t *testing.T) {
	for _, existed := range []bool{false, true} {
		f := newHost(t)
		if existed {
			require.NoError(t, os.MkdirAll(filepath.Join(f.Root, "/home", DefaultAgent), 0o750))
		}
		_, err := runSetup(t, f, defaults())
		require.NoError(t, err)
		b, err := os.ReadFile(filepath.Join(f.Root, nodeinstall.CreatedPath))
		require.NoError(t, err)
		var rec struct {
			Accounts   []nodeinstall.CreatedAccount   `json:"accounts"`
			Workspaces []nodeinstall.CreatedWorkspace `json:"workspaces"`
		}
		require.NoError(t, json.Unmarshal(b, &rec))
		var agent *nodeinstall.CreatedAccount
		for i := range rec.Accounts {
			if rec.Accounts[i].Name == DefaultAgent {
				agent = &rec.Accounts[i]
			}
		}
		require.NotNil(t, agent, "setup did not record the agent it made")
		require.Equal(t, !existed, agent.RemoveHome, "home existed before useradd: %v", existed)
		require.Equal(t, []nodeinstall.CreatedWorkspace{{Path: "/srv/" + DefaultAgent, UID: f.users[DefaultAgent].Uid}}, rec.Workspaces)
	}
}

// The node account enrolls with the EK type root read for approval: an
// --ek-type is handed on, and without one enroll chooses from the same
// TPM's certificates as root did (#24800).
func TestRunHostHandsTheEKTypeToEnroll(t *testing.T) {
	for _, kt := range []string{"", "ecc-nist-p384"} {
		f := newHost(t)
		d := defaults()
		d.EKType = kt
		_, err := runSetup(t, f, d)
		require.NoError(t, err)
		var enroll string
		for _, c := range f.calls {
			if strings.Contains(c, " node enroll ") {
				enroll = c
			}
		}
		require.NotEmpty(t, enroll, "no enroll ran")
		if kt == "" {
			require.NotContains(t, enroll, "--ek-type", "enroll was handed a type nobody chose")
		} else {
			require.True(t, strings.HasSuffix(enroll, " --ek-type "+kt), "enroll %q was not handed --ek-type %s", enroll, kt)
		}
	}
}
