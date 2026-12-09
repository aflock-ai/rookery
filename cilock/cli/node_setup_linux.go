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

package cli

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/ec2imds"
	"github.com/aflock-ai/rookery/cilock/internal/nodeapprove"
	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/aflock-ai/rookery/cilock/internal/nodesetup"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/google/go-tpm/tpm2"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// nodeSetupCmd is `sudo cilock node setup`: everything root does to make
// this host an ALPS 2 node, with every default taken from the invoking
// user's login and printed beside the flag that changes it. It stops at the
// TPM approval; enrollment and serving run as the node account.
func nodeSetupCmd() *cobra.Command {
	var in nodesetup.Inputs
	var fromTag bool
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Make this host an ALPS 2 node: install, add the agent, and print what the approver needs (root)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := nodeinstall.DefaultHost()
			if err != nil {
				return err
			}
			// cilock has no Viper config layer; the Viper-only rule is judge-api's
			// (.claude/rules/judge-api-configuration.md, enforced by forbidigo in
			// judge-api/.golangci.yml only). cilock reads its environment with
			// os.Getenv, as cli/daemon.go and cli/git_verify.go do.
			in.SudoUser = os.Getenv("SUDO_USER")
			if in.SudoUser != "" {
				u, lerr := user.Lookup(in.SudoUser)
				if lerr != nil {
					return fmt.Errorf("looking up %s, who ran sudo: %w", in.SudoUser, lerr)
				}
				uid, lerr := strconv.Atoi(u.Uid)
				if lerr != nil {
					return fmt.Errorf("%s has uid %q", in.SudoUser, u.Uid)
				}
				// root's own login is read the same way: a regular file root owns.
				records, current, lerr := nodesetup.ReadLogin(u.HomeDir, uid)
				if lerr != nil {
					return lerr
				}
				in.Session, in.Tenants = nodesetup.SessionFrom(records, current, in.Platform)
			}
			in.Configured = configuredNode(h.Root)
			if fromTag {
				id, rerr := ec2imds.Client{}.Read(cmd.Context())
				if rerr != nil {
					return rerr
				}
				in.EC2 = &id
			}
			in.TTY = term.IsTerminal(int(os.Stdin.Fd())) // #nosec G115 -- a file descriptor fits in int
			d, err := nodesetup.Resolve(in)
			if err != nil {
				return err
			}
			// Ctrl-C ends the wait for approval and leaves the request to resume.
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			client := &nodeapprove.Client{BaseURL: d.Platform.Value}
			return nodesetup.RunHost(nodesetup.Env{Ctx: ctx, Host: h, Out: cmd.OutOrStdout(), ReadEK: readEK(h.Root, d.EKType), Approve: client.Wait, Activate: auth.ActivateEnrolledAgent, Verify: verifyNode}, d)
		},
	}
	f := cmd.Flags()
	f.StringVar(&in.Platform, "platform-url", "", "platform to register with (default: your cilock login's, else "+nodesetup.DefaultPlatformURL+")")
	f.StringVar(&in.Tenant, "tenant", "", "tenant id to look this TPM's approval up in (default: your cilock login's working tenant)")
	f.StringVar(&in.Agent, "agent", "", "dedicated agent account, created if absent (default: "+nodesetup.DefaultAgent+")")
	f.StringVar(&in.Workspace, "workspace", "", "the agent's workspace (default: /srv/<agent>)")
	f.StringVar(&in.EKType, "ek-type", "", ekTypeUsage)
	f.BoolVar(&fromTag, "tenant-from-ec2-tag", false, "a Pushgate compute workspace: read the tenant from this instance's pushgate:tenant tag over IMDSv2 and send the instance id, so the platform verifies the EK through that tenant's AWS role")
	return cmd
}

// configuredNode is what an earlier setup left: the tenant node.json names
// and the one enabled agent. Anything unreadable or ambiguous is left empty,
// so the default or a flag decides and Resolve still refuses a contradiction
// it can see.
func configuredNode(root string) nodesetup.Configured {
	var c nodesetup.Configured
	if st, err := nodeenroll.LoadState(filepath.Join(root, defaultNodeStateDir)); err == nil && st != nil {
		c.TenantID = st.TenantID
	}
	dropins, _ := filepath.Glob(filepath.Join(root, "/etc/systemd/system/cilock-agent@*.service.d/10-agent.conf"))
	if len(dropins) != 1 {
		return c
	}
	b, err := os.ReadFile(dropins[0]) // #nosec G304 -- a root-owned drop-in under /etc/systemd
	if err != nil {
		return c
	}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			switch k {
			case "User":
				c.Agent = v
			case "WorkingDirectory":
				c.Workspace = v
			}
		}
	}
	return c
}

// readEK reads the EK as the platform will see it, the one enroll will
// present (nodeenroll.SelectEK): its DER SPKI, its
// type and, when the TPM holds one, its certificate.
func readEK(root, ekType string) func() (nodesetup.EK, error) {
	return func() (nodesetup.EK, error) {
		st, err := nodeenroll.LoadState(filepath.Join(root, defaultNodeStateDir))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nodesetup.EK{}, err
		}
		t, err := nodetpm.OpenDevice("/dev/tpmrm0")
		if err != nil {
			return nodesetup.EK{}, err
		}
		defer func() { _ = t.Close() }()
		sel, err := nodeenroll.SelectEK(t, ekType, st)
		if err != nil {
			return nodesetup.EK{}, err
		}
		defer nodetpm.Flush(t, sel.EK)
		pub, err := tpm2.Pub(sel.EK.Public)
		if err != nil {
			return nodesetup.EK{}, err
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return nodesetup.EK{}, err
		}
		return nodesetup.EK{PublicDER: der, CertDER: sel.CertDER, KeyType: sel.KeyType}, nil
	}
}
