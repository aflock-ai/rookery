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

// jade:ring local

//go:build !windows

package cilockd

import (
	"embed"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

// realManagerOutput is what launchctl and systemctl printed on mint workers
// (#25937), embedded because the cilockd-matrix legs run a compiled test
// binary with no source tree.
//
//go:embed testdata/darwin/launchctl-*.txt testdata/linux/systemctl-*.txt
var realManagerOutput embed.FS

// Status is what `cilock doctor` reads (#25858): whether the file at Path
// is install's, and where launchd or the systemd user manager loads the
// service from. It is a read: it runs no command that changes anything.
func TestUserServiceStatusReadsFileAndManager(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		for _, file := range []string{"none", "ours", "foreign"} {
			for _, loaded := range []string{"nowhere", "path", "elsewhere"} {
				name := goos + "/" + file + "/" + loaded
				s := userSvc(t, goos)
				switch file {
				case "ours":
					writeRendered(t, s)
				case "foreign":
					if err := writeReplacing(s.Path(), []byte("hand written\n")); err != nil {
						t.Fatal(err)
					}
				}
				from := map[string]string{"nowhere": "", "path": s.Path(), "elsewhere": "/etc/elsewhere/" + UserServiceLabel}[loaded]
				r := &recorder{loaded: from, unitFileState: "enabled", disabled: "disabled services = {\n\t\"com.apple.x\" => disabled\n\t\"" + UserServiceLabel + "\" => enabled\n}\n"}
				if goos == "linux" {
					r.unit = func(bool) string { return from }
				}
				st, err := s.Status(r.ops())
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if st.Installed != (file == "ours") {
					t.Errorf("%s: Installed %v", name, st.Installed)
				}
				if (st.Foreign != nil) != (file == "foreign") || (st.Foreign != nil && !strings.Contains(st.Foreign.Error(), s.Path())) {
					t.Errorf("%s: Foreign %v", name, st.Foreign)
				}
				if st.LoadedFrom != from {
					t.Errorf("%s: LoadedFrom %q, want %q", name, st.LoadedFrom, from)
				}
				if st.Disabled {
					t.Errorf("%s: an enabled service read as disabled (%s)", name, st.DisabledHow)
				}
				if c := r.changed(); len(c) != 0 {
					t.Errorf("%s: a status read ran %v", name, c)
				}
			}
		}
	}
}

// A unit that is loaded from install's file but will not start at the next
// login is Disabled (review of #25858): systemd keeps FragmentPath for a
// disabled unit, and launchd keeps a loaded job someone ran launchctl
// disable on. Only "enabled" is persistent on systemd; launchd's two
// spellings of disabled are both read.
func TestUserServiceStatusReadsWhetherItStartsAtLogin(t *testing.T) {
	for _, c := range []struct {
		goos, state string
		disabled    bool
	}{
		{"linux", "enabled", false},
		{"linux", "disabled", true},
		{"linux", "enabled-runtime", true},
		{"linux", "masked", true},
		{"linux", "", true},
		{"darwin", "\"" + UserServiceLabel + "\" => enabled", false},
		{"darwin", "\"" + UserServiceLabel + "\" => false", false},
		{"darwin", "", false},
		{"darwin", "\"" + UserServiceLabel + "\" => disabled", true},
		{"darwin", "\"" + UserServiceLabel + "\" => true", true},
		{"darwin", "\"" + UserServiceLabel + ".other\" => disabled", false},
	} {
		s := userSvc(t, c.goos)
		writeRendered(t, s)
		r := &recorder{loaded: s.Path(), unit: func(bool) string { return s.Path() }, unitFileState: c.state, disabled: "disabled services = {\n\t" + c.state + "\n}\n"}
		st, err := s.Status(r.ops())
		if err != nil {
			t.Fatalf("%s %q: %v", c.goos, c.state, err)
		}
		if st.Disabled != c.disabled {
			t.Errorf("%s %q: Disabled %v, want %v", c.goos, c.state, st.Disabled, c.disabled)
		}
		if c.disabled && (st.Enable == "" || st.DisabledHow == "") {
			t.Errorf("%s %q: a disabled service names no way back: %+v", c.goos, c.state, st)
		}
		if c := r.changed(); len(c) != 0 {
			t.Errorf("a status read ran %v", c)
		}
	}
	// The enablement read failing is an error, never "enabled".
	for _, goos := range []string{"darwin", "linux"} {
		s := userSvc(t, goos)
		writeRendered(t, s)
		r := &recorder{loaded: s.Path(), unit: func(bool) string { return s.Path() },
			fail: map[string]int{"/bin/launchctl print-disabled gui/501": 1, "systemctl --user show --property=UnitFileState --value cilockd.service": 1}}
		if st, err := s.Status(r.ops()); err == nil {
			t.Errorf("%s: an unreadable enablement read as %+v", goos, st)
		}
	}
}

// A manager that cannot be asked is an error, never "not loaded"; what was
// read about the file is kept beside it.
func TestUserServiceStatusUnreadableManagerIsAnError(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		s := userSvc(t, goos)
		writeRendered(t, s)
		r := &recorder{fail: map[string]int{lookup: 5, "systemctl --user show --property=FragmentPath --value cilockd.service": 1}}
		st, err := s.Status(r.ops())
		if err == nil {
			t.Fatalf("%s: an unreadable manager read as %+v", goos, st)
		}
		if !st.Installed {
			t.Errorf("%s: the installed file is not reported beside the error", goos)
		}
	}
}

// A GOOS with no login service, or a path that is not clean, is refused
// before any command runs.
func TestUserServiceStatusRefusesWhatInstallRefuses(t *testing.T) {
	for _, s := range []UserService{
		{GOOS: "freebsd", Exe: "/opt/cilock", Home: "/home/a"},
		{GOOS: "linux", Exe: "/opt/cilock", Home: "home/a"},
	} {
		r := &recorder{}
		if _, err := s.Status(r.ops()); err == nil || len(r.argv) != 0 {
			t.Errorf("%+v: err %v, ran %v", s, err, r.argv)
		}
	}
}

func writeRendered(t *testing.T, s UserService) {
	t.Helper()
	content, err := s.Render()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeReplacing(s.Path(), []byte(content)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.Path()); err != nil {
		t.Fatal(err)
	}
}

// An installed file the manager has not loaded is read for the disable
// setting too (#25937): a LaunchAgent someone ran launchctl disable on is
// not loaded at the next login, and install's bootstrap of a disabled label
// fails, so the way back is the enable, not a reinstall.
func TestUserServiceStatusReadsTheDisableSettingOfAnUnloadedFile(t *testing.T) {
	for _, c := range []struct {
		goos     string
		disabled bool
	}{{"darwin", true}, {"darwin", false}, {"linux", true}, {"linux", false}} {
		s := userSvc(t, c.goos)
		writeRendered(t, s)
		state, line := "enabled", "\""+UserServiceLabel+"\" => enabled"
		if c.disabled {
			state, line = "disabled", "\""+UserServiceLabel+"\" => disabled"
		}
		r := &recorder{unitFileState: state, disabled: "\n\tdisabled services = {\n\t\t" + line + "\n\t}\n\n"}
		st, err := s.Status(r.ops())
		if err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
		if st.LoadedFrom != "" || st.Disabled != c.disabled || (c.disabled && st.Enable == "") {
			t.Errorf("%+v: %+v", c, st)
		}
	}
}

// A file that is gone while the manager still has the service loaded from
// it is not asked about enablement (#25937): that read can only fail or
// mislead, and the loaded, deleted service is what the row must report.
func TestUserServiceStatusAsksNoEnablementForADeletedFile(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		s := userSvc(t, goos)
		r := &recorder{loaded: s.Path(), unit: func(bool) string { return s.Path() },
			fail: map[string]int{"/bin/launchctl print-disabled gui/501": 1, "systemctl --user show --property=UnitFileState --value cilockd.service": 1}}
		st, err := s.Status(r.ops())
		if err != nil || st.Installed || st.LoadedFrom != s.Path() {
			t.Errorf("%s: %+v %v", goos, st, err)
		}
		for _, argv := range r.argv {
			if j := strings.Join(argv, " "); strings.Contains(j, "print-disabled") || strings.Contains(j, "UnitFileState") {
				t.Errorf("%s: asked %q for a deleted file", goos, j)
			}
		}
	}
}

// What launchctl really prints (macOS 27.2.1, captured on a mint worker for
// #25937, testdata/darwin/launchctl-*.txt): the absent label exits 113 with
// nothing on stdout, a present job names its plist on a top-level "path = "
// line among nested blocks, and print-disabled lists labels as
// "\"label\" => disabled".
func TestLaunchdReadsRealLaunchctlOutput(t *testing.T) {
	read := func(name string) string {
		b, err := realManagerOutput.ReadFile("testdata/darwin/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	s := userSvc(t, "darwin")
	answer := func(out string, code int) ServiceOps {
		return ServiceOps{Output: func(...string) (string, error) {
			if code != 0 {
				return out, fmt.Errorf("launchctl: %w", exitErr(code))
			}
			return out, nil
		}}
	}
	// 113 is what launchctl exited with on the worker, not the constant under test.
	if from, err := s.loadedFrom(answer(read("launchctl-print-absent-macos27.txt"), 113)); err != nil || from != "" {
		t.Errorf("absent: %q %v", from, err)
	}
	if from, err := s.loadedFrom(answer(read("launchctl-print-present-macos27.txt"), 0)); err != nil || from != "/System/Library/LaunchAgents/com.apple.syncdefaultsd.plist" {
		t.Errorf("present: %q %v", from, err)
	}
	disabled := read("launchctl-print-disabled-macos27.txt")
	var st UserServiceStatus
	if err := s.launchdEnabled(answer(disabled, 0), &st); err != nil || st.Disabled {
		t.Errorf("a label the real list does not name read as %+v %v", st, err)
	}
	// The same list with this label added in the list's own spelling.
	ours := strings.Replace(disabled, "\t\t\"com.apple.Siri.agent\" => disabled\n", "\t\t\"com.apple.Siri.agent\" => disabled\n\t\t\""+UserServiceLabel+"\" => disabled\n", 1)
	if ours == disabled {
		t.Fatal("the fixture no longer has the line the test copies")
	}
	st = UserServiceStatus{}
	if err := s.launchdEnabled(answer(ours, 0), &st); err != nil || !st.Disabled {
		t.Errorf("this label disabled in the real format read as %+v %v", st, err)
	}
}

// What systemctl --user really prints (systemd 255, Ubuntu, captured on a
// mint worker for #25937, testdata/linux/systemctl-*.txt): an absent unit
// answers an empty FragmentPath and an empty UnitFileState with exit 0, and a
// present one its unit file and state. A state other than "enabled" (here a
// static unit) does not start at login.
func TestSystemdReadsRealSystemctlOutput(t *testing.T) {
	read := func(name string) string {
		b, err := realManagerOutput.ReadFile("testdata/linux/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	s := userSvc(t, "linux")
	answer := func(out string) ServiceOps {
		return ServiceOps{Output: func(...string) (string, error) { return out, nil }}
	}
	if from, err := s.loadedUnit(answer(read("systemctl-show-fragmentpath-absent-systemd255.txt"))); err != nil || from != "" {
		t.Errorf("absent: %q %v", from, err)
	}
	if from, err := s.loadedUnit(answer(read("systemctl-show-fragmentpath-present-systemd255.txt"))); err != nil || from != "/usr/lib/systemd/user/dbus.service" {
		t.Errorf("present: %q %v", from, err)
	}
	// A unit the manager has not loaded answers an empty state: no diagnosis,
	// so the row keeps "not loaded" and its install hint. A loaded unit's
	// state other than "enabled" does not start at login.
	for _, c := range []struct {
		name, loadedFrom string
		disabled         bool
	}{
		{"systemctl-show-unitfilestate-absent-systemd255.txt", "", false},
		{"systemctl-show-unitfilestate-absent-systemd255.txt", s.Path(), true},
		{"systemctl-show-unitfilestate-present-systemd255.txt", "", true},
		{"systemctl-show-unitfilestate-present-systemd255.txt", s.Path(), true},
	} {
		st := UserServiceStatus{LoadedFrom: c.loadedFrom}
		if err := s.systemdEnabled(answer(read(c.name)), &st); err != nil || st.Disabled != c.disabled {
			t.Errorf("%+v: %+v %v", c, st, err)
		}
	}
}

// An enablement read that fails after the load state was read is told apart
// from a manager that could not be asked at all (#25937): the error is
// ErrEnablementUnreadable and the load state already read is kept.
func TestUserServiceStatusKeepsTheLoadStateWhenTheEnablementReadFails(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		for _, loaded := range []bool{false, true} {
			s := userSvc(t, goos)
			writeRendered(t, s)
			r := &recorder{fail: map[string]int{"/bin/launchctl print-disabled gui/501": 1, "systemctl --user show --property=UnitFileState --value cilockd.service": 1}}
			if loaded {
				r.loaded = s.Path()
				r.unit = func(bool) string { return s.Path() }
			}
			st, err := s.Status(r.ops())
			want := ""
			if loaded {
				want = s.Path()
			}
			if !errors.Is(err, ErrEnablementUnreadable) || !st.Installed || st.LoadedFrom != want {
				t.Errorf("%s loaded=%v: %+v %v", goos, loaded, st, err)
			}
		}
		// A manager that could not be asked where it loads from is not that error.
		s := userSvc(t, goos)
		writeRendered(t, s)
		r := &recorder{fail: map[string]int{lookup: 5, "systemctl --user show --property=FragmentPath --value cilockd.service": 1}}
		if _, err := s.Status(r.ops()); err == nil || errors.Is(err, ErrEnablementUnreadable) {
			t.Errorf("%s: an unreadable load state read as %v", goos, err)
		}
	}
}
