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

	"github.com/aflock-ai/rookery/cilock/internal/workspacejob"
	"github.com/spf13/cobra"
)

// workspaceLockCmd pins the realized toolchain's closure in
// .cilock-toolchain.lock, the file a workspace checks before it runs a step.
func workspaceLockCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "Pin the toolchain's closure in .cilock-toolchain.lock",
		Long: `lock realizes the flake's toolchain with Nix and writes the SHA-256 of its
whole closure (every store path and its NAR hash) for this system to
.cilock-toolchain.lock. The line is what a workspace will compare the
realized toolchain with before it runs a step (that check ships with the
workspace runner, not in this command), so a substituted compiler cannot run.

Run it at the repository root after changing .cilock/flake.nix or
.cilock/flake.lock, and commit the result. Other systems' lines are kept.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			line, err := (&workspacejob.Job{}).WriteLock(cmd.Context(), ".")
			if err != nil {
				return withExit(exitFailure, err)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Wrote .cilock-toolchain.lock: %s\n", line)
			return err
		},
	}
}
