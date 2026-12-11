// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package cli

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/aflock-ai/rookery/cilock/internal/workspacenode"
)

// nodeModFillCmd is what pushgate-fill.service runs (pushgate-compute/c6h.md
// C6H-D16): the module-cache fill for the tree cilockd checked out, as the
// fill's own user, in the unit's sandbox. Every path is fixed.
func nodeModFillCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "mod-fill",
		Short:  "EXPERIMENTAL: fill a Pushgate compute node's Go module cache (run by pushgate-fill.service; not for direct use)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			d := workspacenode.Download{Tree: nodeunit.FillTreeDir, Request: nodeunit.FillRequest, Cache: nodeunit.ComputeModCacheDir,
				Out: nodeunit.FillOutDir, Log: os.Stderr}
			return d.Run(cmd.Context())
		},
	}
}
