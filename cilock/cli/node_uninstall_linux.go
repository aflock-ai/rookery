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
	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/spf13/cobra"
)

// uninstallHost is the machine node uninstall acts on; tests swap it.
var uninstallHost = nodeinstall.DefaultHost

// nodeUninstallCmd removes the boundary and prints what is left; --purge also removes the node's
// state and the accounts cilock node made (nodeinstall.Uninstall). It signals no process: the
// node shares cilockd with cilockd.service's other roles, which it restarts instead (#15222).
func nodeUninstallCmd() *cobra.Command {
	var purge bool
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove the polkit rule first, wait for polkit to drop it, then the template, and list what is left (root)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := uninstallHost()
			if err != nil {
				return err
			}
			return nodeinstall.Uninstall(h, cmd.OutOrStdout(), purge)
		},
	}
	cmd.Flags().BoolVar(&purge, "purge", false,
		"also remove the node's state directories ("+nodeinstall.NodeStateDir+", "+nodeinstall.NodeRuntimeDir+" and the rest); "+
			"and the accounts and workspaces cilock node recorded making, while they still match the record; anything else is listed")
	return cmd
}
