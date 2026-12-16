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

//go:build !windows

package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/spf13/cobra"
)

// installUse is the install verb's name.
const installUse = "install"

// daemonInstallCmds are `cilock daemon install` and `uninstall` off Windows:
// cilockd as a login service of the person running the command, a
// LaunchAgent on macOS or a systemd --user unit on Linux (#25561). No root and
// no prompt; the role-account install is `render`'s, by the platform's own
// commands. Elsewhere the plan refuses and says so.
func daemonInstallCmds() []*cobra.Command {
	install := &cobra.Command{
		Use:          installUse,
		SilenceUsage: true,
		Short:        "Run cilockd as a login service for this user (a LaunchAgent on macOS, a systemd --user unit on Linux)",
		Args:         cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := thisUserService(true)
			if err != nil {
				return err
			}
			if err := s.Install(serviceOps); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "cilockd is installed for this user: %s starts %s -d at login and restarts it if it stops.\n"+
				"`%s` removes it; `cilock doctor` reports whether it is loaded and answers.\n", s.Path(), s.Exe, cilockd.UninstallCommand)
			return err
		},
	}
	uninstall := &cobra.Command{
		Use:          "uninstall",
		SilenceUsage: true,
		Short:        "Stop cilockd's login service for this user and remove the file install wrote",
		Args:         cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := thisUserService(false)
			if err != nil {
				return err
			}
			err = s.Uninstall(serviceOps)
			if errors.Is(err, cilockd.ErrUserServiceNotInstalled) {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), err.Error()+"; nothing to remove.")
				return err
			}
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "cilockd's login service is stopped and %s is removed.\n", s.Path())
			return err
		},
	}
	return []*cobra.Command{install, uninstall}
}

// thisUserService is the login service for this process's user and binary.
// The binary is pinned by the path the kernel started, links resolved, so the
// service never looks cilock up on a PATH. Only an install (pin) refuses a
// binary under the temporary directory; uninstall needs only the paths.
func thisUserService(pin bool) (cilockd.UserService, error) {
	exe, err := os.Executable()
	if err != nil {
		return cilockd.UserService{}, fmt.Errorf("cilock daemon install: cannot name this binary: %w", err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return cilockd.UserService{}, fmt.Errorf("cilock daemon install: cannot resolve this binary: %w", err)
	}
	if pin {
		// TMPDIR on macOS is under /var/folders, so the system temporary
		// directories are checked as well; each is resolved, as exe is.
		for _, dir := range []string{os.TempDir(), "/tmp", "/var/tmp"} {
			tmp, err := filepath.EvalSymlinks(dir)
			if err != nil {
				tmp = filepath.Clean(dir)
			}
			if strings.HasPrefix(exe, tmp+string(filepath.Separator)) {
				return cilockd.UserService{}, fmt.Errorf("cilock daemon install: this cilock runs from %s, under the temporary directory %s; install cilock somewhere it stays and run that copy", exe, dir)
			}
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return cilockd.UserService{}, err
	}
	// A relative XDG_CONFIG_HOME is ignored, as the XDG spec says; install
	// then refuses if systemd loads the unit from anywhere else.
	cfg := os.Getenv("XDG_CONFIG_HOME")
	if filepath.IsAbs(cfg) {
		cfg = filepath.Clean(cfg)
	} else {
		cfg = ""
	}
	return cilockd.UserService{GOOS: runtime.GOOS, Exe: exe, Home: home, ConfigHome: cfg, UID: os.Getuid()}, nil
}

// doctorLoginService is the daemon-login-service row for this user. It never
// pins the binary: doctor reads where the file is, not what it would start.
func doctorLoginService() DoctorCheck {
	s, err := thisUserService(false)
	if err != nil {
		return DoctorCheck{Name: checkNameDaemonLoginService, Status: doctorWarn, Detail: "could not name this user's login service: " + err.Error()}
	}
	return loginServiceRow(s, serviceOps)
}

// serviceOps runs the plan's commands on this machine.
var serviceOps = cilockd.ServiceOps{Run: runServiceCommand, Output: serviceCommandOutput}

// serviceCommandOutput runs argv, never through a shell, and returns its
// stdout; a nonzero exit keeps its *exec.ExitError in the chain.
func serviceCommandOutput(argv ...string) (string, error) {
	out, err := exec.Command(argv[0], argv[1:]...).Output() // #nosec G204 -- argv is the plan's fixed launchctl/systemctl query
	if err != nil {
		return "", fmt.Errorf("%s: %w", strings.Join(argv, " "), err)
	}
	return string(out), nil
}

// runServiceCommand runs launchctl or systemctl, never through a shell, and
// puts what the command said into the error when it fails.
func runServiceCommand(argv ...string) error {
	out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput() // #nosec G204 -- argv is the plan's fixed launchctl/systemctl verbs
	if err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(argv, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
