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
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/nodeapprove"
	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// installCmd copies a file or makes a directory with its owner and mode;
// runuser runs a command as the node account.
const (
	installCmd = "install"
	runuser    = "runuser"
)

// handoffTemp is the name the node account copies the principal to beside
// its store before renaming it into place, so the store is either the old
// one or the whole new one, never part of a copy.
const handoffTemp = ".agent-credentials.json.handoff"

// HandoffDir is where root stages the principal for the node account: a
// root-owned 0711 directory straight under /var/lib, which every account can
// search. It cannot sit in SetupStateDir, which is 0700.
const HandoffDir = nodeinstall.HandoffDir

// agentStoreFile is the agent store's file name (auth.AgentStorePath).
const agentStoreFile = "agent-credentials.json"

// enrolled is the registration node.json records in this tenant, or nil. It
// only spares a rerun an enroll the platform would refuse (409
// already_registered); it never stands in for an approval.
func enrolled(root string, d Defaults) (*nodeenroll.State, error) {
	st, err := nodeenroll.LoadState(filepath.Join(root, NodeStateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || st == nil || st.RegistrationGitoid == "" || st.TenantID != d.Tenant.Value {
		return nil, err
	}
	return st, nil
}

// register is step 5: the node account registers this TPM as itself, with
// the existing enroll command through the installed binary, and receives the
// principal step 4 redeemed. Root never enrolls. Root's principal and the
// approval request stay, so a run that fails here or later, or a rerun of a
// setup that finished, resumes them: the platform delivers a principal once
// and refuses a new approval for an EK whose approval is live.
func register(env Env, d Defaults, a *nodeapprove.Approval, node *user.User) error {
	h, w := env.Host, env.Out
	st, err := enrolled(h.Root, d)
	if err != nil {
		return err
	}
	if st == nil {
		argv := []string{"-u", nodeunit.NodeUser, "--", "env", "CILOCK_EXPERIMENTAL_NODE=1",
			nodeunit.ShimPath, "node", "enroll", "--tenant", d.Tenant.Value, "--platform-url", d.Platform.Value, "--state-dir", NodeStateDir}
		if d.EKType != "" {
			argv = append(argv, "--ek-type", d.EKType)
		}
		if err = run(h, runuser, argv...); err != nil {
			return fmt.Errorf("registering this node as %s: %w", nodeunit.NodeUser, err)
		}
		if st, err = enrolled(h.Root, d); err != nil || st == nil {
			return errors.Join(fmt.Errorf("node enroll finished but %s holds no registration in tenant %s", NodeStateDir, d.Tenant.Value), err)
		}
	}
	say(w, "  ok   registered as %s (node-registration %s)\n", nodeunit.NodeUser, st.RegistrationGitoid)
	return handOff(env, a, node)
}

// handOff moves the principal from root's store into the node's own,
// written by the node account itself: root hands it a 0600 copy through a
// directory only root can change, and never writes under the node's
// directory. A node that already holds this approval's principal keeps it
// untouched: it renews its own, so root's copy may be the older one. What
// is copied is checked first, so a principal that expired since step 4 is
// never handed on. The staged copy goes once the node holds it.
func handOff(env Env, a *nodeapprove.Approval, node *user.User) error {
	h, w := env.Host, env.Out
	dst := filepath.Join(NodeStateDir, "agent")
	if held, err := holds(filepath.Join(h.Root, dst, agentStoreFile), a); err != nil || held {
		if held {
			say(w, "  ok   %s already holds agent principal %s\n", nodeunit.NodeUser, a.AgentID)
		}
		return err
	}
	src := filepath.Join(SetupStateDir, "agent", agentStoreFile)
	if err := handable(filepath.Join(h.Root, src), a, time.Now()); err != nil {
		return err
	}
	if err := mkdirAs(h, HandoffDir, "0711", "root", "0"); err != nil {
		return err
	}
	if err := searchable(h, HandoffDir); err != nil {
		return err
	}
	staged := filepath.Join(HandoffDir, agentStoreFile)
	tmp := filepath.Join(dst, handoffTemp)
	for _, argv := range [][]string{
		{installCmd, "-m", "0600", "-o", nodeunit.NodeUser, "-g", node.Gid, src, staged},
		{runuser, "-u", nodeunit.NodeUser, "--", installCmd, "-d", "-m", "0700", dst},
		{runuser, "-u", nodeunit.NodeUser, "--", installCmd, "-m", "0600", staged, tmp},
		{runuser, "-u", nodeunit.NodeUser, "--", "mv", "-f", tmp, filepath.Join(dst, agentStoreFile)},
	} {
		if err := run(h, argv[0], argv[1:]...); err != nil {
			// The staged copy goes on failure too: root's own copy is what a
			// rerun hands off, so this one would only linger (#15290).
			return errors.Join(fmt.Errorf("handing the agent principal to %s: %w", nodeunit.NodeUser, err),
				os.RemoveAll(filepath.Join(h.Root, HandoffDir)))
		}
	}
	if err := os.RemoveAll(filepath.Join(h.Root, HandoffDir)); err != nil {
		return err
	}
	say(w, "  ok   agent principal handed to %s in %s\n", nodeunit.NodeUser, dst)
	return nil
}

// alreadySetUp refuses a rerun whose node holds this approval's principal
// although the platform answered for no live registration of it in this
// tenant (#15242 skips steps 4 and 5 only on that verified answer). Whether
// the principal is still sound is never inferred here from a file.
func alreadySetUp(a *nodeapprove.Approval) error {
	return fmt.Errorf("this node already holds agent principal %s for tenant %s, but the platform answered for no live registration of it here; "+
		"check it with cilock node status", a.AgentID, a.TenantID)
}

// holds reports whether the node's store at p already holds this approval's
// principal, unexpired. An absent store holds nothing; one that cannot be
// read, or that holds this principal expired or with no expiry, is refused,
// never a reason to overwrite it or to go on.
func holds(p string, a *nodeapprove.Approval) (bool, error) {
	b, err := os.ReadFile(p) // #nosec G304 -- the node's store under its fixed state directory
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("reading the node's agent principal: %w", err)
	}
	agents, err := auth.ParseAgentStore(b)
	if err != nil {
		return false, fmt.Errorf("reading the node's agent principal %s: %w", p, err)
	}
	for _, c := range agents {
		if a.AgentID == "" || c.AgentID != a.AgentID || c.TenantID != a.TenantID {
			continue
		}
		if c.ExpiresAt.IsZero() || !time.Now().Before(c.ExpiresAt) {
			return false, alreadySetUp(a)
		}
		return true, nil
	}
	return false, nil
}

// handable refuses a store that is missing, unreadable, or holds anything
// but this approval's principal, unexpired, with a stated expiry.
func handable(p string, a *nodeapprove.Approval, now time.Time) error {
	b, err := os.ReadFile(p) // #nosec G304 -- root's own store under the host root
	if err != nil {
		return fmt.Errorf("reading the node's agent principal from root's store: %w", err)
	}
	agents, err := auth.ParseAgentStore(b)
	if err != nil {
		return err
	}
	if len(agents) != 1 {
		return fmt.Errorf("root's store holds %d agent principals, not the node's one; run cilock node setup again", len(agents))
	}
	c := agents[0]
	switch {
	case c.TenantID != a.TenantID || (a.AgentID != "" && c.AgentID != a.AgentID):
		return fmt.Errorf("root's store holds agent %s in tenant %s, not this approval's; run cilock node setup again", c.AgentID, c.TenantID)
	case c.ExpiresAt.IsZero() || !now.Before(c.ExpiresAt):
		setup := filepath.Dir(filepath.Dir(p))
		return errors.Join(errors.New("the node's agent principal expired before it reached the node; run cilock node setup again for a new code"),
			nodeapprove.Clear(setup), os.RemoveAll(filepath.Dir(p)))
	}
	return nil
}

// searchable refuses a staging directory the node account cannot reach:
// every directory from / down to dir must let others search it, or the
// node's install of the staged file fails with permission denied.
func searchable(h nodeinstall.Host, dir string) error {
	for d := dir; d != "/" && d != "."; d = filepath.Dir(d) {
		fi, err := os.Stat(filepath.Join(h.Root, d))
		if err != nil {
			return err
		}
		if fi.Mode().Perm()&0o001 == 0 {
			return fmt.Errorf("%s cannot reach %s: %s is mode %#o", nodeunit.NodeUser, dir, d, fi.Mode().Perm())
		}
	}
	return nil
}
