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
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/aflock-ai/rookery/cilock/githook"
	"github.com/spf13/cobra"
)

// resolveHooksDir returns the repository's effective hooks directory, which
// honours core.hooksPath and is shared by linked worktrees. Tests replace it.
var resolveHooksDir = func(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "rev-parse", "--path-format=absolute", "--git-path", "hooks")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("not inside a git repository: %s", strings.TrimSpace(stderr.String()))
	}
	// Only git's line ending is removed: a hooks path may end in a space.
	return filepath.Clean(strings.TrimSuffix(strings.TrimSuffix(string(out), "\n"), "\r")), nil
}

func gitHooksCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hooks",
		Short: "Install or remove the commit hook that stamps declared work",
		Long: `hooks manages one git hook, prepare-commit-msg, in this repository's hooks
directory (core.hooksPath if set). It runs cilock git stamp, which adds the
work declared with cilock work declare to each commit message. git runs it
even for git commit --no-verify, and it never stops a commit.`,
	}
	cmd.AddCommand(
		gitHooksActionCmd("install", "Add the commit hook to this repository", githook.Install),
		gitHooksActionCmd("uninstall", "Remove the commit hook, if cilock wrote it", githook.Uninstall),
	)
	return cmd
}

func gitHooksActionCmd(name, short string, op func(string) (githook.Action, error)) *cobra.Command {
	return &cobra.Command{
		Use:          name,
		Short:        short,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, err := resolveHooksDir(cmd.Context())
			if err != nil {
				return err
			}
			act, err := op(dir)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", filepath.Join(dir, githook.HookName), act)
			return err
		},
	}
}
