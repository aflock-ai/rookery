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
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/aflock-ai/rookery/cilock/internal/workspaceinit"
	"github.com/spf13/cobra"
)

// initCommandName is the verb that writes the flake.
const initCommandName = "init"

// workspaceFlakePath is where `workspace init` writes, relative to the
// repository root it runs in.
var workspaceFlakePath = filepath.Join(".cilock", "flake.nix")

// WorkspaceCmd groups the verbs for a repository's workspace: the Nix flake
// that names the toolchain its steps run with
// (docs/design/planned/pushgate-compute.md 4.7). Only `init` exists so far.
func WorkspaceCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "workspace",
		Short: "Describe the toolchain a repository's steps run with",
		Long: `workspace manages .cilock/flake.nix, the Nix flake that names the toolchain and
the steps (test, lint) of a repository.`,
	}
	// Local only: no usage telemetry after any workspace command.
	cmd.PersistentPostRun = func(*cobra.Command, []string) {}
	cmd.AddCommand(workspaceInitCmd())
	cmd.AddCommand(workspaceLockCmd())
	return cmd
}

func workspaceInitCmd() *cobra.Command {
	var dryRun, force bool
	cmd := &cobra.Command{
		Use:   initCommandName,
		Short: "Write .cilock/flake.nix from the versions the repository already pins",
		Long: `init reads the versions the repository already pins (go.mod's and go.work's go
and toolchain lines, .nvmrc or package.json engines.node, .python-version,
rust-toolchain.toml or rust-toolchain, and asdf's .tool-versions for what no
other file pins) and writes .cilock/flake.nix: one nixpkgs revision, a
toolchain of the tools it could map, and the steps it could detect (go test,
npm test, cargo test and the like).

Run it at the repository root. It reads files only: no network, no Nix. A
pin it cannot map to a package in its nixpkgs revision is printed as "could
not map" and left out; it never picks a neighbouring version. The same files
always give the same flake.

It refuses to overwrite an existing .cilock/flake.nix without --force.`,
		Example: "  cilock workspace init --dry-run\n  cilock workspace init\n  cilock workspace init --force",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runWorkspaceInit(cmd, dryRun, force)
		},
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print the flake instead of writing it")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite an existing .cilock/flake.nix")
	return cmd
}

func runWorkspaceInit(cmd *cobra.Command, dryRun, force bool) error {
	// os.Root confines every read to the repository: a pin file that is a
	// symlink out of it (a PR can commit one) is refused, so a credential file
	// elsewhere on the machine is never read into the report.
	root, err := os.OpenRoot(".")
	if err != nil {
		return withExit(exitNoInput, err)
	}
	defer func() { _ = root.Close() }()
	plan := workspaceinit.Detect(root.FS())
	stderr := cmd.ErrOrStderr()
	for _, f := range plan.Findings {
		if _, err := fmt.Fprintln(stderr, f.String()); err != nil {
			return err
		}
	}
	if !plan.HasToolchain() {
		if len(plan.Findings) == 0 {
			return withExit(exitNoInput, errors.New("no pinned toolchain version found (looked for go.mod, .nvmrc, package.json engines.node, .python-version, rust-toolchain.toml, rust-toolchain, .tool-versions); nothing to write"))
		}
		return withExit(exitFailure, errors.New("no pinned version could be mapped to a package; nothing to write"))
	}
	flake := workspaceinit.Render(plan)
	if dryRun {
		_, err := cmd.OutOrStdout().Write(flake)
		return err
	}
	if err := writeWorkspaceFlake(flake, force); err != nil {
		return err
	}
	// The lock (flake.lock, with each output's SHA-256 NAR hash) is a later
	// release's job; say so rather than imply the toolchain is pinned by hash.
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Wrote %s. Review it and commit it. No flake.lock yet: this release only writes the flake.\n", workspaceFlakePath)
	return err
}

// writeWorkspaceFlake creates .cilock/flake.nix. Without force it fails if
// anything, a dangling symlink included, is already at the path. With force
// it replaces the path itself (a symlink is replaced, not followed).
func writeWorkspaceFlake(flake []byte, force bool) error {
	dir := filepath.Dir(workspaceFlakePath)
	switch fi, err := os.Lstat(dir); {
	case err == nil && !fi.IsDir():
		return withExit(exitCantCreat, fmt.Errorf("%s exists and is not a directory", dir))
	case errors.Is(err, fs.ErrNotExist):
		if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // G301: a committed repository directory
			return withExit(exitCantCreat, err)
		}
	case err != nil:
		return withExit(exitCantCreat, err)
	}
	if !force {
		return createFlakeExclusive(dir, flake)
	}
	tmp, err := os.CreateTemp(dir, ".flake.nix.*")
	if err != nil {
		return withExit(exitCantCreat, err)
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // gone after the rename; best effort otherwise
	if _, err := tmp.Write(flake); err != nil {
		_ = tmp.Close()
		return withExit(exitIOErr, err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return withExit(exitCantCreat, err)
	}
	if err := closeWith(tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), workspaceFlakePath); err != nil {
		return withExit(exitCantCreat, err)
	}
	return nil
}

func closeWith(f *os.File) error {
	if err := f.Close(); err != nil {
		return withExit(exitIOErr, err)
	}
	return nil
}

// createFlakeExclusive writes the flake to a temporary file and links it into
// place, so the path is created only if nothing is there (a dangling symlink
// included) and is never left half written: a full disk fails before the link.
// A filesystem without hard links falls back to a direct exclusive create.
func createFlakeExclusive(dir string, flake []byte) error {
	tmp, err := os.CreateTemp(dir, ".flake.nix.*")
	if err != nil {
		return withExit(exitCantCreat, err)
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // the link, if made, keeps the content
	if _, err := tmp.Write(flake); err != nil {
		_ = tmp.Close()
		return withExit(exitIOErr, err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return withExit(exitCantCreat, err)
	}
	if err := closeWith(tmp); err != nil {
		return err
	}
	switch err := os.Link(tmp.Name(), workspaceFlakePath); {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrExist):
		return withExit(exitUsage, fmt.Errorf("%s already exists; use --force to overwrite it, or --dry-run to see what init would write", workspaceFlakePath))
	}
	f, err := os.OpenFile(workspaceFlakePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) //nolint:gosec // G302/G304: a committed repository file at a fixed path
	if errors.Is(err, fs.ErrExist) {
		return withExit(exitUsage, fmt.Errorf("%s already exists; use --force to overwrite it, or --dry-run to see what init would write", workspaceFlakePath))
	}
	if err != nil {
		return withExit(exitCantCreat, err)
	}
	if _, err := f.Write(flake); err != nil {
		_ = f.Close()
		_ = os.Remove(workspaceFlakePath)
		return withExit(exitIOErr, err)
	}
	if err := closeWith(f); err != nil {
		_ = os.Remove(workspaceFlakePath) // a delayed write error leaves a partial file
		return err
	}
	return nil
}
