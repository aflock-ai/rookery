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

// agentHookAgents are the harnesses `agent hook` can install for.
var agentHookAgents = []string{agenthook.AdapterClaudeCode, agenthook.AdapterCodex}

// codexTrustNote is printed after every Codex install, changed or not: Codex
// skips a hook until each user trusts it (/hooks), so a hooks file someone
// else committed is as untrusted as a new one, and cilock never trusts one
// for them.
const codexTrustNote = "Codex runs a new or changed hook only after you trust it: run /hooks in Codex and trust the two cilock session hooks."

// AgentHookCmd groups the repository-scoped hook installer.
func AgentHookCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hook",
		Short: "Install or remove the agent-session hooks in a repository",
		Long: `hook manages the hooks that start and end the agent's session log
(cilock session start and end) from a coding agent. They are
repository-scoped: they go in the repository's .claude/settings.json (Claude
Code) or .codex/hooks.json (Codex), never in a home directory.`,
		PersistentPostRun: func(*cobra.Command, []string) {},
	}
	cmd.AddCommand(agentHookActionCmd("install", "Add the agent-session hooks to this repository's harness hook file",
		"adds a synchronous `cilock session start` hook on SessionStart and `cilock session end` on SessionEnd to\n.claude/settings.json (Claude Code) or .codex/hooks.json (Codex), removes the `cilock agent event` hooks an\nolder install added, and leaves every other setting and hook alone. Running it again changes nothing.\nCodex runs the hooks only after you trust them with /hooks; cilock never trusts them for you.", agenthook.Install))
	cmd.AddCommand(agentHookActionCmd("uninstall", "Remove the agent-session hooks from this repository's harness hook file",
		"removes only the hooks install added (and an older install's `cilock agent event` hooks), and any\nevent or group that leaves empty. Running it again changes nothing.", agenthook.Uninstall))
	return cmd
}

func agentHookActionCmd(name, short, long string, act func(dir, adapter string) (string, bool, error)) *cobra.Command {
	var agent, dir string
	cmd := &cobra.Command{
		Use:     name,
		Short:   short,
		Long:    name + " " + long,
		Example: "  cilock agent hook " + name + " --agent claude-code",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ok := false
			for _, a := range agentHookAgents {
				ok = ok || a == agent
			}
			if !ok {
				return withExit(exitUsage, fmt.Errorf("--agent %q is not one of %v", agent, agentHookAgents))
			}
			path, changed, err := act(dir, agent)
			if err != nil {
				return err
			}
			if changed {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s: updated\n", path)
			} else {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s: already up to date\n", path)
			}
			if err == nil && name == "install" && agent == agenthook.AdapterCodex {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), codexTrustNote)
			}
			return err
		},
		PersistentPostRun: func(*cobra.Command, []string) {},
	}
	cmd.Flags().StringVar(&agent, "agent", "claude-code", "the coding agent to install for: claude-code or codex")
	cmd.Flags().StringVar(&dir, "workingdir", ".", "a directory inside the repository")
	return cmd
}
