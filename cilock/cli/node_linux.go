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
	"fmt"

	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/spf13/cobra"
)

// nodeCmd is the experimental ALPS 2 Linux launcher group
// (docs/design/planned/alps2-linux-v5.md §5).
func nodeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:    "node",
		Short:  "EXPERIMENTAL: the ALPS 2 Linux launch boundary (systemd template unit and polkit rule)",
		Hidden: true,
	}
	cmd.AddCommand(
		nodeHostCmd("install", "Install the accounts, the cilock-agent@.service template and the polkit rule (root)", nodeinstall.Install),
		nodeHostCmd("uninstall", "Remove the polkit rule first, then the template, drop-ins and binary (root)", nodeinstall.Uninstall),
		nodeEgressProxyCmd(),
		nodeServeCmd(),
		nodeShimCmd(),
	)
	return cmd
}

func nodeHostCmd(use, short string, act func(nodeinstall.Host) error) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := nodeinstall.DefaultHost()
			if err != nil {
				return err
			}
			if err := act(h); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "cilock node %s: done\n", use)
			return err
		},
	}
}
