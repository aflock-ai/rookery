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
	"errors"

	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/spf13/cobra"
)

// errUninstallDisabled is what node uninstall answers in this release. The node now runs as
// cilockd, the account cilockd.service's other roles share (alps2-contract A1, A2), and
// nodeinstall.Uninstall still ends every process of that account; its rework is #15222.
var errUninstallDisabled = errors.New("uninstall is disabled in this release; see https://github.com/testifysec/judge/issues/15222")

// nodeUninstallCmd refuses before it touches the host; see errUninstallDisabled. The --purge flag
// stays so a scripted call fails on the refusal, not on an unknown flag.
func nodeUninstallCmd() *cobra.Command {
	var purge bool
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Disabled in this release (#15222)",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return errUninstallDisabled
		},
	}
	cmd.Flags().BoolVar(&purge, "purge", false,
		"also remove the node's state directories ("+nodeinstall.NodeStateDir+", "+nodeinstall.NodeRuntimeDir+" and the rest); "+
			"and the accounts and workspaces cilock node recorded making, while they still match the record; anything else is listed")
	return cmd
}
