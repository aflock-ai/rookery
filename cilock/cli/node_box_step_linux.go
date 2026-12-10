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
	"os"
	"os/user"
	"path/filepath"
	"syscall"

	"github.com/aflock-ai/rookery/cilock/internal/boxstep"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/spf13/cobra"
)

// nodeBoxStepCmd is what a compute workspace's launched box runs for one step
// (pushgate-compute/c6h.md): the plan must be the one in this agent's launch
// directory, which the node wrote and the box sees read-only.
func nodeBoxStepCmd() *cobra.Command {
	var plan string
	cmd := &cobra.Command{
		Use:    "box-step",
		Short:  "EXPERIMENTAL: run one Pushgate compute step inside a launched box (not for direct use)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			u, err := user.Current()
			if err != nil {
				return err
			}
			p, err := boxstep.ReadPlan(plan, filepath.Join(nodeunit.LaunchDir, u.Username))
			if err != nil {
				return err
			}
			ws, err := os.Getwd()
			if err != nil {
				return err
			}
			b := boxstep.Box{Workspace: ws, Cilock: nodeunit.ShimPath, Environ: os.Environ(), Exec: execIn}
			return b.Run(cmd.Context(), p)
		},
	}
	cmd.Flags().StringVar(&plan, "plan", "", "the run's plan in this agent's launch directory")
	_ = cmd.MarkFlagRequired("plan")
	return cmd
}

func execIn(dir, argv0 string, argv, env []string) error {
	if err := os.Chdir(dir); err != nil {
		return err
	}
	return syscall.Exec(argv0, argv, env) // #nosec G204 -- the root-owned cilock and a plan the node checked
}
