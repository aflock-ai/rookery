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

// `cilock daemon install` and `uninstall` off Windows (#25561): cilockd as a
// login service of the person who runs the command, serving the owner-only
// socket (`cilock -d`). Nothing here needs root and nothing runs as root: the
// service file and the binary are the user's own, as `cilock -d` started by
// hand is. The role-account install (cilock-d.md §3.3, `render`) is a
// different, root path. This file is what every OS's login service shares;
// userservice_launchd.go is macOS's and userservice_systemd.go Linux's. No build tag: the plan is tested on
// every host; only running it needs the OS.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// userServiceMarker is in every file install writes. Install replaces and
// uninstall removes only a file that carries it: a service file someone wrote
// by hand at the same path is theirs, and is named, never touched.
const userServiceMarker = `written by "cilock daemon install"`

// UserService is what a login-service install acts on.
type UserService struct {
	GOOS string // darwin or linux
	Exe  string // the binary the service starts: absolute, links resolved
	Home string // the user's home directory
	// ConfigHome is XDG_CONFIG_HOME on Linux; empty means Home/.config.
	ConfigHome string
	UID        int
}

// ServiceOps is what an install needs from the machine: run a command (never
// through a shell). A command that ran and exited nonzero returns an error
// wrapping one with an ExitCode method (*exec.ExitError); one that could not
// run returns any other error.
type ServiceOps struct {
	Run func(argv ...string) error
	// Output is Run that also returns what the command printed on stdout.
	Output func(argv ...string) (string, error)
}

// ErrUserServiceNotInstalled is Uninstall's answer when there was nothing to
// remove. The command treats it as done.
var ErrUserServiceNotInstalled = errors.New("cilockd is not installed as a login service for this user")

// Path is where the service file is written.
func (s UserService) Path() string {
	if s.GOOS == goosLinux {
		return s.systemdPath()
	}
	return s.launchdPath()
}

func (s UserService) check() error {
	if s.GOOS != goosDarwin && s.GOOS != goosLinux {
		return fmt.Errorf("cilock daemon install: no login service on %s (macOS and Linux; Windows installs a service)", s.GOOS)
	}
	for name, p := range map[string]string{"binary": s.Exe, "home": s.Home, "XDG_CONFIG_HOME": s.ConfigHome} {
		if p == "" && name == "XDG_CONFIG_HOME" {
			continue
		}
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return fmt.Errorf("cilock daemon install: the %s path %q is not a clean absolute path", name, p)
		}
		if strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return fmt.Errorf("cilock daemon install: the %s path %q holds a control character", name, p)
		}
	}
	if s.UID < 0 {
		return fmt.Errorf("cilock daemon install: uid %d", s.UID)
	}
	return nil
}

// Render is the service file's content. The binary is named by the absolute
// path it was installed from, so the service never looks cilock up on a PATH.
func (s UserService) Render() (string, error) {
	if err := s.check(); err != nil {
		return "", err
	}
	if s.GOOS == goosLinux {
		return renderUserUnit(s.Exe), nil
	}
	return renderUserPlist(s.Exe, s.LogPath()), nil
}

// Install writes the service file and (re)starts the service from it. Run it
// twice and the second run leaves the same file and one running daemon.
func (s UserService) Install(ops ServiceOps) error {
	content, err := s.Render()
	if err != nil {
		return err
	}
	if s.GOOS == goosLinux {
		return s.systemdInstall(ops, []byte(content))
	}
	return s.launchdInstall(ops, []byte(content))
}

// Uninstall stops the service and removes the file install wrote. It removes
// nothing else: state and logs are the user's.
func (s UserService) Uninstall(ops ServiceOps) error {
	if err := s.check(); err != nil {
		return err
	}
	if s.GOOS == goosLinux {
		return s.systemdUninstall(ops)
	}
	return s.launchdUninstall(ops)
}

// UserServiceStatus is what `cilock doctor` reads about the login service
// (#25858): whether the file at Path is one install wrote, and where launchd or
// the systemd user manager loads the service from.
type UserServiceStatus struct {
	// Installed is true when the file at Path carries userServiceMarker.
	Installed bool
	// Foreign is the refusal install and uninstall give a file at Path that
	// they did not write; nil when there is none.
	Foreign error
	// LoadedFrom is the file the manager loads the service from; "" is none.
	LoadedFrom string
	// Disabled is a service loaded from Path that the manager will not start
	// at the next login: a systemd unit that is not enabled (systemd keeps
	// FragmentPath for a disabled unit), or a label launchd lists as disabled.
	// It is read only for install's own file, loaded from Path or not loaded
	// at all (#25937). DisabledHow is what the manager said, and Enable the
	// command that makes it start at login again.
	Disabled    bool
	DisabledHow string
	Enable      string
}

// Manager names what runs the login service on s.GOOS, as a person reads it;
// "" where there is no login service.
func (s UserService) Manager() string {
	switch s.GOOS {
	case goosDarwin:
		return "launchd"
	case goosLinux:
		return "your systemd user manager"
	}
	return ""
}

// ErrEnablementUnreadable is Status's error when the manager answered where it
// loads the service from but not whether the service is disabled: the load
// state Status returns beside it is confirmed (#25937).
var ErrEnablementUnreadable = errors.New("whether it is disabled could not be read")

// Validate is the check install, uninstall and Status make before anything:
// a GOOS with a login service and clean absolute paths.
func (s UserService) Validate() error { return s.check() }

// Status reads the file and asks the manager, and changes nothing. The error
// is a manager that could not be asked; what was read of the file is kept
// beside it.
func (s UserService) Status(ops ServiceOps) (UserServiceStatus, error) {
	var st UserServiceStatus
	if err := s.check(); err != nil {
		return st, err
	}
	switch err := s.ours("install"); {
	case err == nil:
		st.Installed = true
	case !errors.Is(err, ErrUserServiceNotInstalled):
		st.Foreign = err
	}
	var err error
	if s.GOOS == goosLinux {
		st.LoadedFrom, err = s.loadedUnit(ops)
	} else {
		st.LoadedFrom, err = s.loadedFrom(ops)
	}
	// A file that is gone, or a service loaded from elsewhere, is not asked
	// about: the row reports those from what was read already.
	if err != nil || !st.Installed || (st.LoadedFrom != "" && st.LoadedFrom != s.Path()) {
		return st, err
	}
	if s.GOOS == goosLinux {
		err = s.systemdEnabled(ops, &st)
	} else {
		err = s.launchdEnabled(ops, &st)
	}
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrEnablementUnreadable, err)
	}
	return st, err
}

// exitCode is the exit status err carries when the command ran and exited;
// ok is false for nil and for a command that could not be run at all.
func exitCode(err error) (int, bool) {
	var e interface{ ExitCode() int }
	if err == nil || !errors.As(err, &e) {
		return 0, false
	}
	return e.ExitCode(), true
}

// ours refuses unless the file at Path is one install wrote: a regular file
// carrying userServiceMarker. Nothing there is ErrUserServiceNotInstalled;
// anything else there is a refusal naming it.
func (s UserService) ours(verb string) error {
	fi, err := os.Lstat(s.Path())
	if errors.Is(err, os.ErrNotExist) {
		return ErrUserServiceNotInstalled
	}
	if err != nil {
		return err
	}
	foreign := fmt.Errorf("cilock daemon %s: %s was not written by cilock daemon install, so it is left alone; if it is yours and you want cilock's, stop it and remove it, then run cilock daemon install", verb, s.Path())
	if !fi.Mode().IsRegular() || fi.Size() > 64<<10 {
		return foreign
	}
	b, err := os.ReadFile(s.Path())
	if err != nil {
		return err
	}
	if !bytes.Contains(b, []byte(userServiceMarker)) {
		return foreign
	}
	return nil
}

// writeReplacing writes content to path through a new file in the same
// directory and a rename, so a link planted at path in the meantime is
// replaced, never followed, and a crash leaves the old file or the new one.
func writeReplacing(path string, content []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
