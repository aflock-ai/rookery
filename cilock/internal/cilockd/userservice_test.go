// jade:ring local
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

// Unix paths throughout: the login service exists on macOS and Linux only.

//go:build !windows

package cilockd

import (
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// recorder is ServiceOps that records every command and fails the ones
// named: a positive value is the exit status the command exited with, a
// negative one a command that could not be started.
type recorder struct {
	argv [][]string
	fail map[string]int
	// loaded is the plist launchctl print says the job was loaded from; ""
	// is a launchd with no such service (exit 113).
	loaded string
	// unit is what systemctl show says cilockd.service is loaded from,
	// before and after a daemon-reload ran; nil is nowhere.
	unit func(reloaded bool) string
	// unitFileState is systemctl's UnitFileState for the unit; disabled is
	// launchctl print-disabled's output for the domain.
	unitFileState string
	disabled      string
}

type exitErr int

func (e exitErr) Error() string { return "exit status " + strconv.Itoa(int(e)) }
func (e exitErr) ExitCode() int { return int(e) }

func (r *recorder) run(argv ...string) error {
	r.argv = append(r.argv, argv)
	switch code := r.fail[strings.Join(argv, " ")]; {
	case code > 0:
		return fmt.Errorf("%s: %w", argv[0], exitErr(code))
	case code < 0:
		return errors.New("fork/exec: resource temporarily unavailable")
	}
	return nil
}

func (r *recorder) ops() ServiceOps {
	return ServiceOps{Run: r.run, Output: func(argv ...string) (string, error) {
		if err := r.run(argv...); err != nil {
			return "", err
		}
		if argv[0] == "systemctl" && strings.Contains(strings.Join(argv, " "), "--property=UnitFileState") {
			return r.unitFileState + "\n", nil
		}
		if len(argv) > 1 && argv[1] == "print-disabled" {
			return r.disabled, nil
		}
		if argv[0] == "systemctl" {
			if r.unit == nil {
				return "\n", nil
			}
			reloaded := false
			for _, a := range r.argv {
				reloaded = reloaded || strings.Join(a, " ") == "systemctl --user daemon-reload"
			}
			return r.unit(reloaded) + "\n", nil
		}
		if r.loaded == "" {
			return "", fmt.Errorf("%s: %w", argv[0], exitErr(launchdNoSuchService))
		}
		return "gui/501/com.testifysec.cilockd = {\n\tactive count = 1\n\tpath = " + r.loaded + "\n\tstate = running\n\tstdout path = /x\n}\n", nil
	}}
}

// changed is every command r ran that is not a read.
func (r *recorder) changed() [][]string {
	var out [][]string
	for _, argv := range r.argv {
		if (len(argv) < 2 || !strings.HasPrefix(argv[1], "print")) && (len(argv) < 3 || argv[2] != "show") {
			out = append(out, argv)
		}
	}
	return out
}

const (
	bootout = "/bin/launchctl bootout gui/501/com.testifysec.cilockd"
	lookup  = "/bin/launchctl print gui/501/com.testifysec.cilockd"
)

func userSvc(t *testing.T, goos string) UserService {
	t.Helper()
	home := t.TempDir()
	return UserService{GOOS: goos, Exe: "/opt/cilock/bin/cilock", Home: home, UID: 501}
}

func TestUserServicePaths(t *testing.T) {
	d := UserService{GOOS: "darwin", Home: "/Users/a"}
	if got, want := d.Path(), "/Users/a/Library/LaunchAgents/com.testifysec.cilockd.plist"; got != want {
		t.Fatalf("darwin path %q, want %q", got, want)
	}
	if got, want := d.LogPath(), "/Users/a/Library/Logs/cilockd.log"; got != want {
		t.Fatalf("darwin log %q, want %q", got, want)
	}
}

// The plist parses as XML and names exactly the binary and -d, whatever the
// path holds.
func TestUserServicePlistArgvSurvivesMarkup(t *testing.T) {
	for _, exe := range []string{"/Users/a/bin/cilock", "/Users/a/<b>&c'\"/cilock", "/Users/a/]]>/cilock"} {
		s := UserService{GOOS: "darwin", Exe: exe, Home: "/Users/a", UID: 501}
		out, err := s.Render()
		if err != nil {
			t.Fatalf("%q: %v", exe, err)
		}
		var doc struct {
			Dict struct {
				Inner []struct {
					XMLName xml.Name
					Strings []string `xml:"string"`
					Text    string   `xml:",chardata"`
				} `xml:",any"`
			} `xml:"dict"`
		}
		if err := xml.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("%q: plist does not parse: %v", exe, err)
		}
		var argv []string
		var label string
		for i, el := range doc.Dict.Inner {
			if el.XMLName.Local == "key" && i+1 < len(doc.Dict.Inner) {
				switch el.Text {
				case "ProgramArguments":
					argv = doc.Dict.Inner[i+1].Strings
				case "Label":
					label = doc.Dict.Inner[i+1].Text
				}
			}
		}
		if !reflect.DeepEqual(argv, []string{exe, "-d"}) {
			t.Fatalf("%q: ProgramArguments %q", exe, argv)
		}
		if label != UserServiceLabel {
			t.Fatalf("label %q", label)
		}
	}
}

func TestUserServiceRefusesWhatItCannotPin(t *testing.T) {
	for name, s := range map[string]UserService{
		"relative binary":   {GOOS: "darwin", Exe: "cilock", Home: "/Users/a"},
		"unclean binary":    {GOOS: "darwin", Exe: "/Users/a/../b/cilock", Home: "/Users/a"},
		"newline in binary": {GOOS: "darwin", Exe: "/Users/a/x\n/cilock", Home: "/Users/a"},
		"relative home":     {GOOS: "darwin", Exe: "/bin/cilock", Home: "Users/a"},
		"empty home":        {GOOS: "darwin", Exe: "/bin/cilock"},
		"negative uid":      {GOOS: "darwin", Exe: "/bin/cilock", Home: "/Users/a", UID: -1},
		"linux newline":     {GOOS: "linux", Exe: "/home/a/x\nExecStartPre=/bin/evil", Home: "/home/a"},
		"relative XDG":      {GOOS: "linux", Exe: "/bin/cilock", Home: "/home/a", ConfigHome: "cfg"},
		"freebsd":           {GOOS: "freebsd", Exe: "/bin/cilock", Home: "/home/a"},
		"windows":           {GOOS: "windows", Exe: `C:\cilock.exe`, Home: `C:\Users\a`},
	} {
		if _, err := s.Render(); err == nil {
			t.Errorf("%s: rendered, want a refusal", name)
		}
		r := &recorder{}
		if err := s.Install(r.ops()); err == nil || len(r.argv) != 0 {
			t.Errorf("%s: install %v after %q, want a refusal before any command", name, err, r.argv)
		}
	}
}

// A job loaded from this install's own plist is booted out and loaded again;
// with none loaded, the plist is just loaded.
func TestUserServiceInstallReplacesItsOwnLoadedJob(t *testing.T) {
	s := userSvc(t, "darwin")
	r := &recorder{}
	if err := s.Install(r.ops()); err != nil {
		t.Fatal(err)
	}
	if want := [][]string{{"/bin/launchctl", "bootstrap", "gui/501", s.Path()}}; !reflect.DeepEqual(r.changed(), want) {
		t.Fatalf("commands %q, want %q", r.changed(), want)
	}
	r = &recorder{loaded: s.Path()}
	if err := s.Install(r.ops()); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"/bin/launchctl", "bootout", "gui/501/com.testifysec.cilockd"},
		{"/bin/launchctl", "bootstrap", "gui/501", s.Path()},
	}
	if !reflect.DeepEqual(r.changed(), want) {
		t.Fatalf("commands %q, want %q", r.changed(), want)
	}
	if fi, err := os.Stat(filepath.Dir(s.LogPath())); err != nil || !fi.IsDir() {
		t.Fatalf("log directory not made: %v", err)
	}
	got, _ := os.ReadFile(s.Path())
	if plist, _ := s.Render(); string(got) != plist {
		t.Fatal("plist on disk differs from the render")
	}
	if entries, _ := os.ReadDir(filepath.Dir(s.Path())); len(entries) != 1 {
		t.Fatalf("LaunchAgents holds %d entries, want only the plist", len(entries))
	}
}

// A job of the same label that launchd loaded from any other plist (an
// administrator's /Library/LaunchAgents one), or whose source launchd will not
// say, is neither stopped nor replaced, and uninstall leaves this user's plist.
func TestUserServiceLeavesAJobItDidNotLoad(t *testing.T) {
	for name, r := range map[string]*recorder{
		"admin job":         {loaded: "/Library/LaunchAgents/com.testifysec.cilockd.plist"},
		"lookup not run":    {fail: map[string]int{lookup: -1}},
		"lookup failed":     {fail: map[string]int{lookup: 1}},
		"no path in answer": {loaded: " "},
	} {
		s := userSvc(t, "darwin")
		if err := s.Install(r.ops()); err == nil {
			t.Fatalf("%s: install passed", name)
		}
		if c := r.changed(); len(c) != 0 {
			t.Fatalf("%s: install ran %q", name, c)
		}
		if _, err := os.Lstat(s.Path()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: install wrote the plist: %v", name, err)
		}
		if err := s.Install((&recorder{}).ops()); err != nil {
			t.Fatal(err)
		}
		r.argv = nil
		if err := s.Uninstall(r.ops()); err == nil || errors.Is(err, ErrUserServiceNotInstalled) {
			t.Fatalf("%s: uninstall %v, want a refusal", name, err)
		}
		if c := r.changed(); len(c) != 0 {
			t.Fatalf("%s: uninstall ran %q", name, c)
		}
		if _, err := os.Lstat(s.Path()); err != nil {
			t.Fatalf("%s: uninstall removed the plist: %v", name, err)
		}
	}
}

// A bootstrap launchd keeps refusing fails the install after three asks, and a
// plist the install created is removed so it cannot start at the next login.
func TestUserServiceInstallReportsAFailedStart(t *testing.T) {
	s := userSvc(t, "darwin")
	r := &recorder{fail: map[string]int{"/bin/launchctl bootstrap gui/501 " + s.Path(): 5}}
	if err := s.Install(r.ops()); err == nil {
		t.Fatal("install passed while the service did not start")
	}
	if n := len(r.changed()); n != 3 {
		t.Fatalf("ran %q, want three bootstraps", r.changed())
	}
	if _, err := os.Lstat(s.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plist of a failed first install kept: %v", err)
	}
}

// A link planted where the plist goes is refused and left, never written
// through.
func TestUserServiceInstallDoesNotWriteThroughALink(t *testing.T) {
	s := userSvc(t, "darwin")
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(s.Path()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, s.Path()); err != nil {
		t.Fatal(err)
	}
	for verb, do := range map[string]func(ServiceOps) error{"install": s.Install, "uninstall": s.Uninstall} {
		r := &recorder{loaded: s.Path()}
		if err := do(r.ops()); err == nil {
			t.Fatalf("%s accepted a link at the plist path", verb)
		}
		if c := r.changed(); len(c) != 0 {
			t.Fatalf("%s ran %q before refusing", verb, c)
		}
		if b, _ := os.ReadFile(victim); string(b) != "keep" {
			t.Fatalf("%s wrote through the link: %q", verb, b)
		}
		if fi, err := os.Lstat(s.Path()); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("%s did not leave the link in place", verb)
		}
	}
}

// A plist someone wrote by hand at the same path is theirs: neither install
// nor uninstall stops it, replaces it or removes it.
func TestUserServiceLeavesAHandWrittenFile(t *testing.T) {
	s := userSvc(t, "darwin")
	if err := os.MkdirAll(filepath.Dir(s.Path()), 0o755); err != nil {
		t.Fatal(err)
	}
	mine := []byte("<plist><dict><key>Label</key><string>com.testifysec.cilockd</string></dict></plist>\n")
	if err := os.WriteFile(s.Path(), mine, 0o644); err != nil {
		t.Fatal(err)
	}
	for verb, do := range map[string]func(ServiceOps) error{"install": s.Install, "uninstall": s.Uninstall} {
		r := &recorder{loaded: s.Path()}
		if err := do(r.ops()); err == nil || errors.Is(err, ErrUserServiceNotInstalled) {
			t.Fatalf("%s over a hand-written file: %v, want a refusal", verb, err)
		}
		if c := r.changed(); len(c) != 0 {
			t.Fatalf("%s ran %q before refusing", verb, c)
		}
		if b, _ := os.ReadFile(s.Path()); string(b) != string(mine) {
			t.Fatalf("%s changed the hand-written file", verb)
		}
	}
}

func TestUserServiceUninstall(t *testing.T) {
	s := userSvc(t, "darwin")
	if err := s.Uninstall((&recorder{}).ops()); !errors.Is(err, ErrUserServiceNotInstalled) {
		t.Fatalf("uninstall with nothing installed or loaded: %v", err)
	}
	// Installed and loaded: booted out, then removed.
	if err := s.Install((&recorder{}).ops()); err != nil {
		t.Fatal(err)
	}
	r := &recorder{loaded: s.Path()}
	if err := s.Uninstall(r.ops()); err != nil {
		t.Fatal(err)
	}
	if want := [][]string{{"/bin/launchctl", "bootout", "gui/501/com.testifysec.cilockd"}}; !reflect.DeepEqual(r.changed(), want) {
		t.Fatalf("commands %q", r.changed())
	}
	if _, err := os.Lstat(s.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plist still there: %v", err)
	}
	// Installed, not loaded: removed with no bootout.
	if err := s.Install((&recorder{}).ops()); err != nil {
		t.Fatal(err)
	}
	r = &recorder{}
	if err := s.Uninstall(r.ops()); err != nil || len(r.changed()) != 0 {
		t.Fatalf("uninstall of an unloaded job: %v, ran %q", err, r.changed())
	}
	// Plist deleted while the job stays loaded from it: still stopped, never
	// reported as not installed.
	r = &recorder{loaded: s.Path()}
	if err := s.Uninstall(r.ops()); err != nil {
		t.Fatalf("uninstall of a loaded job whose plist is gone: %v", err)
	}
	if want := [][]string{{"/bin/launchctl", "bootout", "gui/501/com.testifysec.cilockd"}}; !reflect.DeepEqual(r.changed(), want) {
		t.Fatalf("commands %q", r.changed())
	}
}

// A bootout that fails keeps the plist, so a stop that did not happen is
// reported and can be retried.
func TestUserServiceUninstallKeepsThePlistWhenTheStopFails(t *testing.T) {
	s := userSvc(t, "darwin")
	if err := s.Install((&recorder{}).ops()); err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{5, 3, -1} {
		if err := s.Uninstall((&recorder{loaded: s.Path(), fail: map[string]int{bootout: code}}).ops()); err == nil {
			t.Fatalf("bootout %d: uninstall passed", code)
		}
		if _, err := os.Lstat(s.Path()); err != nil {
			t.Fatalf("bootout %d: plist removed: %v", code, err)
		}
	}
}
