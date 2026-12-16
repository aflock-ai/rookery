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

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

// The doctor's other tests run on hosts that may have a real cilockd agent
// or unit loaded; they see a login service that is not installed. The row's
// own logic is tested below against a fake launchd and systemd.
func init() {
	loginServiceCheck = func() DoctorCheck {
		s := cilockd.UserService{GOOS: "linux", Exe: "/opt/cilock/bin/cilock", Home: "/nonexistent/cilock-doctor-test", UID: 1000}
		return loginServiceRow(s, fakeManager{}.ops())
	}
}

type fakeExit int

func (e fakeExit) Error() string { return "exit status" }
func (e fakeExit) ExitCode() int { return int(e) }

// fakeManager answers launchctl print and systemctl show: from is where the
// service is loaded from ("" is nowhere), fail an error from asking.
type fakeManager struct {
	from     string
	fail     error
	ran      *[]string
	disabled bool
	// failEnable fails only the enablement read.
	failEnable error
}

func (m fakeManager) ops() cilockd.ServiceOps {
	return cilockd.ServiceOps{
		Run: func(argv ...string) error {
			if m.ran != nil {
				*m.ran = append(*m.ran, strings.Join(argv, " "))
			}
			return errors.New("doctor must not change the login service")
		},
		Output: func(argv ...string) (string, error) {
			if m.ran != nil {
				*m.ran = append(*m.ran, strings.Join(argv, " "))
			}
			if m.fail != nil {
				return "", m.fail
			}
			if m.failEnable != nil && strings.Contains(strings.Join(argv, " "), "UnitFileState") || m.failEnable != nil && len(argv) > 1 && argv[1] == "print-disabled" {
				return "", m.failEnable
			}
			if argv[0] == "systemctl" && strings.Contains(strings.Join(argv, " "), "UnitFileState") {
				if m.disabled {
					return "disabled\n", nil
				}
				return "enabled\n", nil
			}
			if len(argv) > 1 && argv[1] == "print-disabled" {
				state := "enabled"
				if m.disabled {
					state = "disabled"
				}
				return "disabled services = {\n\t\"com.testifysec.cilockd\" => " + state + "\n}\n", nil
			}
			if argv[0] == "systemctl" {
				return m.from + "\n", nil
			}
			if m.from == "" {
				return "", fakeExit(113)
			}
			return "gui/501/com.testifysec.cilockd = {\n\tpath = " + m.from + "\n}\n", nil
		},
	}
}

// daemon-login-service over every state of the file and the manager (#25858):
// passes only when install's own file is what the manager loads; a machine
// without it is skip, never a failure, and says the one command; a state the
// row cannot vouch for warns and never offers an install that would refuse.
func TestDoctorLoginServiceRow(t *testing.T) {
	type want struct {
		status string
		hint   string // a command the hint must name; "" means no install hint
		detail []string
	}
	unreadable := errors.New("Failed to connect to bus")
	for _, goos := range []string{"darwin", "linux"} {
		manager := map[string]string{"darwin": "launchd", "linux": "systemd user manager"}[goos]
		for _, file := range []string{"none", "ours", "foreign"} {
			for _, loaded := range []string{"nowhere", "path", "elsewhere", "unreadable"} {
				name := goos + "/" + file + "/" + loaded
				s := cilockd.UserService{GOOS: goos, Exe: "/opt/cilock/bin/cilock", Home: t.TempDir(), UID: 501}
				switch file {
				case "ours":
					content, err := s.Render()
					if err != nil {
						t.Fatal(err)
					}
					writeServiceFile(t, s.Path(), content)
				case "foreign":
					writeServiceFile(t, s.Path(), "hand written\n")
				}
				m := fakeManager{from: map[string]string{"path": s.Path(), "elsewhere": "/etc/elsewhere/cilockd"}[loaded]}
				if loaded == "unreadable" {
					m.fail = unreadable
				}
				var ran []string
				m.ran = &ran
				c := loginServiceRow(s, m.ops())

				var w want
				switch {
				case file == "foreign":
					w = want{doctorWarn, "", []string{s.Path(), "not written by cilock daemon install"}}
				case loaded == "elsewhere":
					w = want{doctorWarn, "", []string{manager, "/etc/elsewhere/cilockd", s.Path()}}
				case file == "none" && loaded == "path":
					w = want{doctorWarn, cilockd.UninstallCommand, []string{manager, s.Path(), "no file"}}
				case file == "none" && loaded == "unreadable":
					// No file, and a manager that could not be asked: the error is
					// said, and no install is offered that needs that manager.
					w = want{doctorSkip, "", []string{"not installed", s.Path(), manager, unreadable.Error()}}
				case file == "none":
					w = want{doctorSkip, cilockd.InstallCommand, []string{"not installed", s.Path()}}
				case loaded == "unreadable":
					w = want{doctorWarn, "", []string{s.Path(), manager, unreadable.Error()}}
				case loaded == "nowhere":
					w = want{doctorWarn, cilockd.InstallCommand, []string{s.Path(), manager, "not loaded"}}
				default:
					w = want{doctorPass, "", []string{s.Path(), manager}}
				}
				if c.Name != checkNameDaemonLoginService || c.Status != w.status {
					t.Errorf("%s: %s %s, want %s: %q", name, c.Name, c.Status, w.status, c.Detail)
				}
				for _, d := range w.detail {
					if !strings.Contains(c.Detail, d) {
						t.Errorf("%s: detail %q does not say %q", name, c.Detail, d)
					}
				}
				if w.hint != "" && !strings.Contains(c.Hint, "`"+w.hint+"`") {
					t.Errorf("%s: hint %q does not name `%s`", name, c.Hint, w.hint)
				}
				if w.hint != cilockd.InstallCommand && strings.Contains(c.Hint, cilockd.InstallCommand) {
					t.Errorf("%s: hint %q offers an install that would refuse or do nothing", name, c.Hint)
				}
				for _, argv := range ran {
					if !strings.Contains(argv, " print") && !strings.Contains(argv, " show ") {
						t.Errorf("%s: doctor ran %q", name, argv)
					}
				}
			}
		}
	}
}

// A service install wrote and the manager loads, but that will not start at
// the next login, is a warning that names the way back, never a pass (review
// of #25858: systemd keeps FragmentPath for a disabled unit).
func TestDoctorLoginServiceRowDisabled(t *testing.T) {
	for goos, way := range map[string]string{"linux": "`" + cilockd.InstallCommand + "`", "darwin": "`/bin/launchctl enable gui/501/com.testifysec.cilockd`"} {
		s := cilockd.UserService{GOOS: goos, Exe: "/opt/cilock/bin/cilock", Home: t.TempDir(), UID: 501}
		content, err := s.Render()
		if err != nil {
			t.Fatal(err)
		}
		writeServiceFile(t, s.Path(), content)
		c := loginServiceRow(s, fakeManager{from: s.Path(), disabled: true}.ops())
		if c.Status != doctorWarn || !strings.Contains(c.Detail, "next login") || !strings.Contains(c.Hint, way) {
			t.Errorf("%s: %+v, want a warning naming %s", goos, c, way)
		}
	}
}

// A path the plan refuses is a warning that says why, never "not installed"
// with an install that would refuse the same path (review of #25858).
func TestDoctorLoginServiceRowUnusablePath(t *testing.T) {
	var ran []string
	for _, s := range []cilockd.UserService{
		{GOOS: "linux", Exe: "/opt/cilock/bin/cilock", Home: "home/relative", UID: 1},
		{GOOS: "darwin", Exe: "/opt/cilock/bin/cilock", Home: "/Users/a\nb", UID: 1},
		{GOOS: "linux", Exe: "/opt/cilock/bin/cilock", Home: "/home/a", ConfigHome: "/home/a/../b", UID: 1},
	} {
		c := loginServiceRow(s, fakeManager{ran: &ran}.ops())
		if c.Status != doctorWarn || strings.Contains(c.Hint, cilockd.InstallCommand) || strings.Contains(c.Detail, "not installed") {
			t.Errorf("%+v: %+v", s, c)
		}
	}
	if len(ran) != 0 {
		t.Errorf("an unusable path asked the manager: %v", ran)
	}
}

// A system with no login service (not macOS or Linux) is a skip that says so,
// and runs nothing.
func TestDoctorLoginServiceRowOtherOS(t *testing.T) {
	var ran []string
	c := loginServiceRow(cilockd.UserService{GOOS: "freebsd", Exe: "/opt/cilock", Home: t.TempDir()}, fakeManager{ran: &ran}.ops())
	if c.Status != doctorSkip || !strings.Contains(c.Detail, "freebsd") || len(ran) != 0 {
		t.Fatalf("%+v ran %v", c, ran)
	}
}

// The row is one of the daemon rows, after daemon-reachable.
func TestDoctorLoginServiceIsADaemonRow(t *testing.T) {
	if daemonCheckNames[1] != checkNameDaemonLoginService || checkNameDaemonLoginService != "daemon-login-service" {
		t.Fatalf("daemon rows %v", daemonCheckNames)
	}
}

func writeServiceFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// An installed file that is disabled and not loaded is told how to enable it,
// never only to reinstall (#25937): install's bootstrap of a disabled label
// fails on macOS.
func TestDoctorLoginServiceRowDisabledAndUnloaded(t *testing.T) {
	for goos, enable := range map[string]string{"darwin": "/bin/launchctl enable gui/501/com.testifysec.cilockd", "linux": cilockd.InstallCommand} {
		s := cilockd.UserService{GOOS: goos, Exe: "/opt/cilock/bin/cilock", Home: t.TempDir(), UID: 501}
		content, err := s.Render()
		if err != nil {
			t.Fatal(err)
		}
		writeServiceFile(t, s.Path(), content)
		c := loginServiceRow(s, fakeManager{disabled: true}.ops())
		if c.Status != doctorWarn || !strings.Contains(c.Detail, "disabled") || !strings.Contains(c.Hint, "`"+enable+"`") {
			t.Errorf("%s: %+v, want a warning naming `%s`", goos, c, enable)
		}
		if i, j := strings.Index(c.Hint, enable), strings.Index(c.Hint, cilockd.InstallCommand); goos == "darwin" && (j < 0 || i > j) {
			t.Errorf("%s: hint %q must enable before it installs", goos, c.Hint)
		}
	}
}

// A deleted file the manager still loads warns even when the enablement read
// would fail (#25937): the read is not made for a file that is gone.
func TestDoctorLoginServiceRowDeletedFileWithAFailingEnablementRead(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		s := cilockd.UserService{GOOS: goos, Exe: "/opt/cilock/bin/cilock", Home: t.TempDir(), UID: 501}
		c := loginServiceRow(s, fakeManager{from: s.Path(), failEnable: errors.New("Failed to connect to bus")}.ops())
		if c.Status != doctorWarn || !strings.Contains(c.Detail, "no file there") || !strings.Contains(c.Hint, cilockd.UninstallCommand) {
			t.Errorf("%s: %+v", goos, c)
		}
	}
}

// A load state the manager confirmed is kept when only the enablement read
// fails (#25937): an unloaded service still says "not loaded" with its
// install hint, a loaded one says it is loaded, and each adds only that the
// disable state could not be read. Neither passes.
func TestDoctorLoginServiceRowKeepsTheLoadStateWhenTheEnablementReadFails(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		for _, loaded := range []bool{false, true} {
			s := cilockd.UserService{GOOS: goos, Exe: "/opt/cilock/bin/cilock", Home: t.TempDir(), UID: 501}
			content, err := s.Render()
			if err != nil {
				t.Fatal(err)
			}
			writeServiceFile(t, s.Path(), content)
			m := fakeManager{failEnable: errors.New("Failed to connect to bus")}
			if loaded {
				m.from = s.Path()
			}
			c := loginServiceRow(s, m.ops())
			name := goos
			if loaded {
				name += "/loaded"
			}
			if c.Status != doctorWarn || strings.Contains(c.Detail, "loads it could not be read") ||
				!strings.Contains(c.Detail, "whether it is disabled could not be read") || !strings.Contains(c.Detail, "Failed to connect to bus") {
				t.Errorf("%s: %+v", name, c)
			}
			if !loaded && (!strings.Contains(c.Detail, "has not loaded it") || !strings.Contains(c.Hint, "`"+cilockd.InstallCommand+"`")) {
				t.Errorf("%s: the confirmed unloaded state or its hint is lost: %+v", name, c)
			}
			if loaded && (!strings.Contains(c.Detail, "loads cilockd from it") || strings.Contains(c.Hint, cilockd.InstallCommand)) {
				t.Errorf("%s: the confirmed loaded state is lost: %+v", name, c)
			}
		}
	}
}
