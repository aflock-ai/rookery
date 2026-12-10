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

	"github.com/aflock-ai/rookery/cilock/agenthook"
	"github.com/spf13/cobra"
)

// sessionHookCmd manages the prepare-commit-msg hook that stamps the
// Agent-Session trailer (agent-sessions.md 13.1).
func sessionHookCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hook",
		Short: "Install or remove the git hook that stamps Agent-Session: on the agent's commits",
		Long: `hook manages a prepare-commit-msg hook in the repository's hooks directory
(core.hooksPath when set, else the common git directory's, which every linked
worktree shares). On a commit made while the enrolled agent's session is live,
it sets the commit's Agent-Session: trailer to the session id. The hook never
stops a commit: it runs cilock only when cilock is installed and always exits 0.
A prepare-commit-msg hook cilock did not write, or one edited since, is never
replaced or removed.`,
		PersistentPostRun: func(*cobra.Command, []string) {},
	}
	cmd.AddCommand(sessionHookActionCmd("install", "Install the Agent-Session commit hook in this repository", agenthook.InstallCommitHook))
	cmd.AddCommand(sessionHookActionCmd("uninstall", "Remove the Agent-Session commit hook from this repository", agenthook.UninstallCommitHook))
	return cmd
}

func sessionHookActionCmd(name, short string, act func(dir string) (string, bool, error)) *cobra.Command {
	var dir string
	cmd := &cobra.Command{
		Use:     name,
		Short:   short,
		Example: "  cilock session hook " + name,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, changed, err := act(dir)
			if err != nil {
				return err
			}
			state := "already up to date"
			if changed {
				state = "updated"
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", path, state)
			return err
		},
		PersistentPostRun: func(*cobra.Command, []string) {},
	}
	cmd.Flags().StringVar(&dir, "workingdir", ".", "a directory inside the repository")
	return cmd
}
