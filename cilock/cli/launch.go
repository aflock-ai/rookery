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

package cli

import (
	"fmt"
	"os/user"
	"strconv"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodeclient"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/spf13/cobra"
)

// LaunchCmd is `cilock launch --profile systemd -- <argv>`: ask the ALPS 2
// node on this host to start the agent in its sandbox unit and hand back the
// signed launch-boundary receipt (docs/design/planned/alps2-linux-v5.md
// section 7.2 row C6). EXPERIMENTAL: registered, like `cilock node`, only
// with CILOCK_EXPERIMENTAL_NODE=1 until the v5.0 path ships.
func LaunchCmd() *cobra.Command {
	o := nodeclient.Options{SocketPath: nodeevidence.NodeSocketPath}
	cmd := &cobra.Command{
		Use:    "launch --user <agent> [--outfile <receipt.json>] -- <command> [args...]",
		Short:  "EXPERIMENTAL: start an agent in the ALPS 2 sandbox unit and print its launch receipt",
		Hidden: true,
		Long: `Asks the node (` + nodeevidence.NodeSocketPath + `) to start <command> as the agent
user in cilock-agent@<agent>.service. On success it prints one JSON line,
{"launch_id","receipt_sha256","receipt_gitoid"}, and exits 0 while the agent
keeps running. --outfile is created by this process (it must not exist) and
holds the exact receipt bytes receipt_sha256 names. With --wait it then prints
{"launch_id","ended_at","exit_status"} when the agent ends and exits with the
agent's status (128+signal if it was killed). On a refusal nothing is written,
the reason goes to stderr and the exit is non-zero.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.ArgsLenAtDash() != 0 {
				return errLaunchDash
			}
			node, err := user.Lookup(nodeunit.NodeUser)
			if err != nil {
				return fmt.Errorf("the node account %s: %w (is `cilock node install` done?)", nodeunit.NodeUser, err)
			}
			if o.NodeUID, err = strconv.Atoi(node.Uid); err != nil {
				return fmt.Errorf("the node account %s has uid %q: %w", nodeunit.NodeUser, node.Uid, err)
			}
			o.Argv = args
			_, err = nodeclient.Launch(cmd.Context(), o, cmd.OutOrStdout())
			return err
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.Profile, "profile", nodeclient.ProfileSystemd, "launch profile; only systemd exists")
	f.StringVar(&o.User, "user", "", "the agent account enabled with `cilock node enable-agent` (required)")
	f.StringVar(&o.Workspace, "workspace", "", "the agent's workspace; empty means the one its drop-in names")
	f.StringVar(&o.Outfile, "outfile", "", "write the receipt envelope here (created 0600; must not exist)")
	f.BoolVar(&o.Wait, "wait", false, "wait for the agent to end, print launch.ended and exit with its status")
	_ = cmd.MarkFlagRequired("user")
	return cmd
}

type launchError string

func (e launchError) Error() string { return string(e) }

const errLaunchDash = launchError("put the agent command after --, e.g. cilock launch --user agent1 -- /usr/bin/claude -p hi")
