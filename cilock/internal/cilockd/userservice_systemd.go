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

package cilockd

// The Linux login service: a systemd --user unit (#25561). No build tag, like
// the rest of the plan.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// UserServiceUnit is the systemd --user unit's name.
const UserServiceUnit = "cilockd.service"

// systemctl is argv for systemctl on the calling user's manager.
func systemctl(args ...string) []string {
	return append([]string{"systemctl", "--user"}, args...)
}

func (s UserService) systemdPath() string {
	base := s.ConfigHome
	if base == "" {
		base = filepath.Join(s.Home, ".config")
	}
	return filepath.Join(base, "systemd", "user", UserServiceUnit)
}

// systemdQuote is p as one ExecStart word: double-quoted, with the quote and
// backslash escaped and the specifier and variable characters doubled.
func systemdQuote(p string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`)
	return `"` + r.Replace(p) + `"`
}

func renderUserUnit(exe string) string {
	return `# cilockd for this user: ` + userServiceMarker + `, removed by "cilock daemon uninstall".
[Unit]
Description=cilockd, the cilock signing daemon, for this user

[Service]
# exec: a restart fails when the binary cannot be executed, not after.
Type=exec
ExecStart=` + systemdQuote(exe) + ` -d
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`
}

// loadedUnit is the file the user's systemd manager loads cilockd.service
// from; "" when it has none. Any failure to ask is an error: a unit whose
// source cannot be read is never enabled, restarted or disabled.
func (s UserService) loadedUnit(ops ServiceOps) (string, error) {
	out, err := ops.Output(systemctl("show", "--property=FragmentPath", "--value", UserServiceUnit)...)
	if err != nil {
		return "", fmt.Errorf("cilock daemon: cannot ask systemd where %s comes from, so nothing is changed: %w", UserServiceUnit, err)
	}
	return strings.TrimSpace(out), nil
}

// systemdEnabled reads whether the unit starts at the next login: only
// UnitFileState "enabled" does ("enabled-runtime" is gone at the next boot).
func (s UserService) systemdEnabled(ops ServiceOps, st *UserServiceStatus) error {
	out, err := ops.Output(systemctl("show", "--property=UnitFileState", "--value", UserServiceUnit)...)
	if err != nil {
		return fmt.Errorf("cilock daemon: cannot ask systemd whether %s is enabled: %w", UserServiceUnit, err)
	}
	state := strings.TrimSpace(out)
	// systemd answers an empty state for a unit it has not loaded (captured,
	// systemd 255): that says nothing about enablement (#25937).
	if state == "" && st.LoadedFrom == "" {
		return nil
	}
	if state != "enabled" {
		st.Disabled, st.DisabledHow, st.Enable = true, "UnitFileState="+state, InstallCommand
	}
	return nil
}

// notOurUnit refuses when the manager loads cilockd.service from any file but
// the one install writes: a unit in /etc/systemd/user, or under another
// XDG_CONFIG_HOME than this shell's, is not this install's.
func (s UserService) notOurUnit(verb, from string) error {
	if from == "" || from == s.Path() {
		return nil
	}
	return fmt.Errorf("cilock daemon %s: your systemd user manager loads %s from %s, not %s, so it is left alone (is XDG_CONFIG_HOME different in this shell?)", verb, UserServiceUnit, from, s.Path())
}

// systemdInstall writes the unit and enables and (re)starts it, once the
// manager confirms it loads cilockd.service from this file. A unit this
// install created is taken back out when that fails, so it cannot start at
// the next login.
func (s UserService) systemdInstall(ops ServiceOps, content []byte) error {
	from, err := s.loadedUnit(ops)
	if err != nil {
		return err
	}
	if err := s.notOurUnit("install", from); err != nil {
		return err
	}
	oerr := s.ours("install")
	if oerr != nil && !errors.Is(oerr, ErrUserServiceNotInstalled) {
		return oerr
	}
	created := oerr != nil
	if err := writeReplacing(s.Path(), content); err != nil {
		return err
	}
	// undo takes back only what this call did: the enable it ran (never a
	// disable by name of a unit some other file provides) and the file it
	// created.
	enabled := false
	undo := func(err error) error {
		if created {
			if enabled {
				_ = ops.Run(systemctl("disable", UserServiceUnit)...)
			}
			_ = os.Remove(s.Path())
			_ = ops.Run(systemctl("daemon-reload")...)
		}
		return err
	}
	if err := ops.Run(systemctl("daemon-reload")...); err != nil {
		return undo(err)
	}
	from, err = s.loadedUnit(ops)
	if err != nil {
		return undo(err)
	}
	if from != s.Path() {
		return undo(s.notOurUnit("install", from+" (or nowhere)"))
	}
	for _, argv := range [][]string{systemctl("enable", UserServiceUnit), systemctl("restart", UserServiceUnit)} {
		if err := ops.Run(argv...); err != nil {
			return undo(err)
		}
		enabled = true
	}
	return nil
}

// systemdUninstall disables and stops the unit and removes its file. The file
// goes only once systemd has disabled and stopped it; a unit the manager
// still loads from this path after its file was deleted is still stopped.
func (s UserService) systemdUninstall(ops ServiceOps) error {
	from, err := s.loadedUnit(ops)
	if err != nil {
		return err
	}
	if err := s.notOurUnit("uninstall", from); err != nil {
		return err
	}
	oerr := s.ours("uninstall")
	fileGone := errors.Is(oerr, ErrUserServiceNotInstalled)
	if oerr != nil && !(fileGone && from != "") {
		return oerr
	}
	if from != "" {
		if err := ops.Run(systemctl("disable", "--now", UserServiceUnit)...); err != nil {
			return fmt.Errorf("cilock daemon uninstall: systemd did not disable and stop %s, so %s is kept: %w", UserServiceUnit, s.Path(), err)
		}
	}
	if !fileGone {
		if err := os.Remove(s.Path()); err != nil {
			return err
		}
	}
	return ops.Run(systemctl("daemon-reload")...)
}
