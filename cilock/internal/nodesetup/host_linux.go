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

package nodesetup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// Node directories the commands run as the node account need before any
// service makes them: cilockd cannot create either itself. They are
// nodeinstall's, so the paths setup makes are the ones uninstall removes.
const (
	NodeStateDir   = nodeinstall.NodeStateDir
	NodeRuntimeDir = nodeinstall.NodeRuntimeDir
)

// Env is the host setup acts on and where it reports. Ctx ends the wait
// for approval (Ctrl-C); ReadEK reads the TPM as root; Approve waits for the
// approval (nodeapprove.Client.Wait); Activate redeems the agent principal
// the approval delivered (auth.ActivateEnrolledAgent).
type Env struct {
	Ctx      context.Context
	Host     nodeinstall.Host
	Out      io.Writer
	ReadEK   func() (EK, error)
	Approve  Approver
	Activate Activator
	// Verify reads what the platform says about this node, for step 4 to
	// decide whether it needs an approval at all (#15242).
	Verify Verifier
}

// ErrNoTPM is a host setup cannot make an ALPS 2 node of.
var ErrNoTPM = errors.New("this host has no TPM 2.0 at /dev/tpmrm0, so it cannot be an ALPS 2 node. " +
	"Turn on fTPM or PTT in firmware, or on AWS launch the instance with NitroTPM. Without one, collections from here reach ALPS 1 at most")

// RunHost is setup's root phases: check the host, install the boundary, make
// the node's directories, add the agent, wait for a human to approve this
// TPM, have the node account register it and take the principal, and start
// the node's unit. Each phase is safe to repeat, so a rerun picks up where
// the last one stopped, the open approval request included. A rerun on a
// node the platform says is live, principal included, skips the approval and
// the registration and only starts the node; any other answer for a recorded
// node refuses before a code is shown (#15242). Root never enrolls: the node
// account runs the enroll command.
func RunHost(env Env, d Defaults) error {
	w := env.Out
	h := env.Host
	if h.Euid != 0 {
		return errors.New("cilock node setup must run as root: it creates accounts and writes under /etc and /usr/libexec")
	}
	say(w, "cilock node setup   every default can be changed with the flag beside it\n")
	say(w, "  platform   %-40s (%s; --platform-url)\n", d.Platform.Value, d.Platform.From)
	say(w, "  tenant     %-40s (%s; --tenant)\n", tenantLabel(d), d.Tenant.From)
	say(w, "  agent      %-40s (%s; --agent)\n", d.Agent.Value, d.Agent.From)
	say(w, "  workspace  %-40s (%s; --workspace)\n", d.Workspace.Value, d.Workspace.From)
	say(w, "  The tenant only says where to look up this TPM's approval; the passkey approval is the authority.\n")

	say(w, "\n1/6 Check this host\n")
	if err := checkHost(w, h); err != nil {
		return err
	}
	say(w, "\n2/6 Install the node (root: accounts, /etc and /usr/libexec)\n")
	if err := nodeinstall.Install(h); err != nil {
		return err
	}
	node, err := h.LookupUser(nodeunit.NodeUser)
	if err != nil {
		return fmt.Errorf("looking up %s after install: %w", nodeunit.NodeUser, err)
	}
	for _, dir := range []struct{ path, mode string }{{NodeStateDir, "0700"}, {NodeRuntimeDir, "0755"}} {
		// The account's own primary gid, never a group assumed to share its name.
		if err = mkdirAs(h, dir.path, dir.mode, nodeunit.NodeUser, node.Gid); err != nil {
			return err
		}
	}
	say(w, "  ok   accounts, template, polkit rule, %s and %s\n", NodeStateDir, NodeRuntimeDir)

	say(w, "\n3/6 Add the agent (root: account and drop-in)\n")
	if err = addAgent(w, h, d); err != nil {
		return err
	}

	say(w, "\n4/6 Approve this TPM (a tenant owner or admin, with a passkey)\n")
	live, err := alreadyApproved(env, d)
	if err != nil {
		return err
	}
	if live {
		say(w, "\n5/6 Register this node (as %s)\n", nodeunit.NodeUser)
		say(w, "  ok   already registered; nothing enrolled or handed off\n")
		say(w, "\n6/6 Start the node (root: %s, run as %s)\n", nodeunit.ServeUnitName, nodeunit.NodeUser)
		return serve(env, d)
	}
	a, err := approve(env.Ctx, env, d)
	if err != nil {
		return err
	}
	if err := principal(env, d, a); err != nil {
		return err
	}

	say(w, "\n5/6 Register this node (as %s)\n", nodeunit.NodeUser)
	if err := register(env, d, a, node); err != nil {
		return err
	}

	say(w, "\n6/6 Start the node (root: %s, run as %s)\n", nodeunit.ServeUnitName, nodeunit.NodeUser)
	return serve(env, d)
}

func tenantLabel(d Defaults) string {
	if d.TenantName == "" {
		return d.Tenant.Value
	}
	return d.TenantName + " (" + d.Tenant.Value + ")"
}

// checkHost runs the read-only doctor checks that matter before anything is
// written. The installed-file checks are skipped: install writes them next,
// and same-uid-view asks a cilockd that has not started yet.
func checkHost(w io.Writer, h nodeinstall.Host) error {
	for _, c := range nodeinstall.Doctor(h) {
		switch c.Name {
		case "template", "polkit-rule", "polkit-rule-loaded", "polkit-rule-scoped", "tpm-access", "transient-unit-refused", "same-uid-view":
			continue
		case "tpm":
			if c.Status != "pass" {
				return ErrNoTPM
			}
		}
		if c.Status == "fail" {
			return fmt.Errorf("%s: %s", c.Name, c.Detail)
		}
		say(w, "  %-4s %-8s %s\n", label(c.Status), c.Name, c.Detail)
	}
	return nil
}

func label(status string) string {
	if status == "pass" {
		return "ok"
	}
	return status
}

// addAgent creates the dedicated account and its workspace when they are
// missing, then enables it. An account that exists is used only if
// enable-agent's checks pass: uid >= 1000, no privileged group, a workspace
// only it can write.
func addAgent(w io.Writer, h nodeinstall.Host, d Defaults) error {
	name, ws := d.Agent.Value, d.Workspace.Value
	u, err := h.LookupUser(name)
	var unknown user.UnknownUserError
	switch {
	case errors.As(err, &unknown):
		// useradd --create-home reuses a home that is already there; only one it made is purge's.
		_, herr := os.Lstat(filepath.Join(h.Root, "/home", name))
		homeExisted := !errors.Is(herr, os.ErrNotExist)
		if err = run(h, "useradd", "--create-home", "--user-group", "--shell", "/usr/sbin/nologin", name); err != nil {
			return err
		}
		if u, err = h.LookupUser(name); err != nil {
			return fmt.Errorf("looking up agent account %s after creating it: %w", name, err)
		}
		if err = nodeinstall.RecordAccount(h, name, !homeExisted && u.HomeDir == "/home/"+name); err != nil {
			return err
		}
		say(w, "  ok   account %s created (no login shell)\n", name)
	case err != nil:
		return fmt.Errorf("looking up agent account %s: %w", name, err)
	default:
		say(w, "  ok   account %s exists\n", name)
	}
	if _, err := os.Lstat(filepath.Join(h.Root, ws)); errors.Is(err, os.ErrNotExist) {
		// The account's own primary gid: an account made with useradd -N
		// has no group named after it.
		if err := mkdirAs(h, ws, "0750", name, u.Gid); err != nil {
			return err
		}
		if err := nodeinstall.RecordWorkspace(h, ws, u.Uid); err != nil {
			return err
		}
	}
	if err := nodeinstall.EnableAgent(h, nodeunit.AgentSpec{User: name, Workspace: ws}); err != nil {
		return fmt.Errorf("%w. Setup never uses a human or privileged account as the agent; fix the account or name another with --agent", err)
	}
	say(w, "  ok   %s may be launched in %s\n", name, ws)
	return nil
}

// mkdirAs is root's only way to create a directory: install -d, after every
// ancestor of p is checked to be a real directory that root owns and only
// root can write. Whoever can change an ancestor could swap it for a
// symlink between this check and the mkdir, steering root's write into a
// protected location; an ancestor only root controls cannot be swapped.
func mkdirAs(h nodeinstall.Host, p, mode, owner, gid string) error {
	for dir := filepath.Dir(p); ; dir = filepath.Dir(dir) {
		if err := rootOnly(h, dir); err != nil {
			return fmt.Errorf("refusing to create %s: %w", p, err)
		}
		if dir == "/" || dir == "." {
			break
		}
	}
	return run(h, "install", "-d", "-m", mode, "-o", owner, "-g", gid, p)
}

func rootOnly(h nodeinstall.Host, dir string) error {
	full := filepath.Join(h.Root, dir)
	fi, err := os.Lstat(full)
	if errors.Is(err, os.ErrNotExist) {
		// install -d creates it as root. Nobody else can create it first:
		// its nearest existing ancestor is checked by the same walk.
		return nil
	}
	if err != nil {
		return err
	}
	owner, err := h.OwnerOf(full)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0o022 != 0 || owner != 0 {
		return fmt.Errorf("%s is not a root-owned directory only root can change", dir)
	}
	return nil
}

func run(h nodeinstall.Host, name string, args ...string) error {
	if out, err := h.Run(name, args...); err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// groupHex spaces a digest in groups of four for reading aloud.
func groupHex(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		end := min(i+4, len(s))
		b.WriteString(s[i:end])
	}
	return b.String()
}

// say writes one line of setup's report. The report is for a person at a
// terminal; a failed write leaves nothing to recover, so it is not an error.
func say(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }
