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
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/aflock-ai/rookery/cilock/workstamp"
	"github.com/spf13/cobra"
)

// resolveGitDir returns the current worktree's own git dir. Tests replace it.
var resolveGitDir = func(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "rev-parse", "--absolute-git-dir")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("not inside a git repository: %s", strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

// WorkCmd groups the work declaration: which issue or task this worktree's
// commits belong to (docs/design/planned/agent-plugin-portability.md 4.1).
func WorkCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   workCommandName,
		Short: "Declare the work this worktree's commits belong to",
		Long: `work records which issue or task the commits in this worktree belong to.
Once the commit hook is installed, every commit made here gets a trailer
naming it, for example "Work: ENG-123". The declaration is per worktree and
stays until you change or clear it.

A key is an issue key (ENG-123), a GitHub issue (#42 or owner/repo#42), an
agent's own task (task:<id>), or none for work with no ticket.`,
	}
	// Local only: no usage telemetry after any work command.
	cmd.PersistentPostRun = func(*cobra.Command, []string) {}
	cmd.AddCommand(workDeclareCmd(), workShowCmd(), workClearCmd())
	return cmd
}

func workDeclareCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "declare <key>",
		Short:   "Set the work for this worktree",
		Example: "  cilock work declare ENG-123\n  cilock work declare testifysec/judge#42\n  cilock work declare none",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			gitDir, err := resolveGitDir(cmd.Context())
			if err != nil {
				return err
			}
			if err := workstamp.Declare(gitDir, args[0]); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Declared %s for this worktree. Commits carry it as \"Work: %s\" once the prepare-commit-msg hook runs cilock git stamp.\n", args[0], args[0])
			return err
		},
	}
}

func workShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Print the work declared for this worktree",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			gitDir, err := resolveGitDir(cmd.Context())
			if err != nil {
				return err
			}
			key, err := workstamp.Declared(gitDir)
			if err != nil {
				return err
			}
			if key == "" {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "No work declared for this worktree.")
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), key)
			return err
		},
	}
}

func workClearCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "clear",
		Short: "Remove the work declared for this worktree",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			gitDir, err := resolveGitDir(cmd.Context())
			if err != nil {
				return err
			}
			return workstamp.Clear(gitDir)
		},
	}
}

// gitStampCommandName is the leaf name; updatecheck.go skips the release check
// for it.
const gitStampCommandName = "stamp"

// workCommandName is the group name; updatecheck.go skips the release check
// for it.
const workCommandName = "work"

// gitStampCmd is what the prepare-commit-msg hook runs. It always exits 0: a
// failure prints one line and leaves the message alone, because a hook that
// fails aborts the commit.
func gitStampCmd() *cobra.Command {
	return &cobra.Command{
		Use:   gitStampCommandName + " <message-file> [source] [commit]",
		Short: "Add the declared work to a commit message (run by the prepare-commit-msg hook)",
		Long: `stamp adds a "Work: <key>" trailer to the commit message file git passes to
the prepare-commit-msg hook, from the work declared for this worktree with
cilock work declare. A message that already has a Work trailer is left alone,
so a rebased or amended commit keeps its original stamp. With nothing
declared it changes nothing. A commit that opens the editor (git commit with
no -m or -F, or with --edit) is not stamped, so leaving the editor empty still
aborts it. A message made only of comment lines (for example a lone
"#42 Fix login") is committed unstamped, because whether git keeps it
depends on a cleanup mode the hook cannot see. It never fails the commit.`,
		Args:          cobra.RangeArgs(1, 3),
		SilenceErrors: true,
		SilenceUsage:  true,
		// Runs on every commit: no usage telemetry after it.
		PersistentPostRun: func(*cobra.Command, []string) {},
		RunE: func(cmd *cobra.Command, args []string) error {
			source := ""
			if len(args) > 1 {
				source = args[1]
			}
			if err := runGitStamp(cmd.Context(), args[0], source); err != nil {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "cilock git stamp: %v (commit not stamped; it goes ahead)\n", err)
			}
			return nil
		},
	}
}

// noEditor is the GIT_EDITOR value git gives a commit hook when no editor
// will open (measured on git 2.56: -m, -F, --amend --no-edit, merge
// --no-edit, cherry-pick, rebase). With an editor coming, the message is not
// final: a trailer added now could turn an abandoned message into a commit,
// or sit beside status comments git strips later. Those commits are not
// stamped.
const noEditor = ":"

// readMessageConfig reads the repository's comment marker: core.commentString
// or its alias core.commentChar, whichever git reads last. Tests replace it.
var readMessageConfig = func(ctx context.Context) workstamp.Message {
	out, err := exec.CommandContext(ctx, "git", "config", "--get-regexp", `^core\.comment(char|string)$`).Output()
	if err != nil {
		return workstamp.Message{}
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	_, value, _ := strings.Cut(lines[len(lines)-1], " ")
	return workstamp.Message{CommentChar: value}
}

// editorSources are the sources for which git starts from its own template:
// plain `git commit` (no source) and a commit template. The message is the
// person's to write, so it is never stamped, whatever GIT_EDITOR says.
var editorSources = map[string]bool{"": true, "template": true}

func runGitStamp(ctx context.Context, msgFile, source string) error {
	if editorSources[source] || os.Getenv("GIT_EDITOR") != noEditor {
		return nil
	}
	gitDir, err := resolveGitDir(ctx)
	if err != nil {
		return err
	}
	key, err := workstamp.Declared(gitDir)
	if err != nil || key == "" {
		return err
	}
	if _, err := os.Stat(msgFile); err != nil {
		return err
	}
	return workstamp.Stamp(ctx, msgFile, []workstamp.Trailer{{Key: workstamp.KeyWork, Value: key}}, readMessageConfig(ctx))
}
