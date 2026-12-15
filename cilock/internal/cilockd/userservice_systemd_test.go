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

// Unix paths throughout, as userservice_test.go.

//go:build !windows

package cilockd

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// unitAt is a manager that loads cilockd.service from before until a
// daemon-reload, and from after once one ran.
func unitAt(before, after string) func(bool) string {
	return func(reloaded bool) string {
		if reloaded {
			return after
		}
		return before
	}
}

func TestUserServiceSystemdPaths(t *testing.T) {
	l := UserService{GOOS: "linux", Home: "/home/a"}
	if got, want := l.Path(), "/home/a/.config/systemd/user/cilockd.service"; got != want {
		t.Fatalf("path %q, want %q", got, want)
	}
	l.ConfigHome = "/home/a/cfg"
	if got, want := l.Path(), "/home/a/cfg/systemd/user/cilockd.service"; got != want {
		t.Fatalf("XDG path %q, want %q", got, want)
	}
}

// The unit starts the binary it was installed from, by absolute path, as one
// word, whatever characters that path holds.
func TestUserServiceSystemdExecStartIsOneLiteralWord(t *testing.T) {
	for exe, want := range map[string]string{
		"/opt/cilock/bin/cilock":          `ExecStart="/opt/cilock/bin/cilock" -d`,
		"/home/a b/cilock":                `ExecStart="/home/a b/cilock" -d`,
		`/home/a/%h$HOME"x\y/cilock`:      `ExecStart="/home/a/%%h$$HOME\"x\\y/cilock" -d`,
		"/home/a/${PATH};rm -rf ~/cilock": `ExecStart="/home/a/$${PATH};rm -rf ~/cilock" -d`,
	} {
		unit, err := UserService{GOOS: "linux", Exe: exe, Home: "/home/a"}.Render()
		if err != nil {
			t.Fatalf("%q: %v", exe, err)
		}
		var lines []string
		for _, l := range strings.Split(unit, "\n") {
			if strings.HasPrefix(l, "ExecStart") {
				lines = append(lines, l)
			}
		}
		if len(lines) != 1 || lines[0] != want {
			t.Fatalf("%q: ExecStart lines %q, want [%q]", exe, lines, want)
		}
	}
}

func TestUserServiceSystemdInstallIsIdempotent(t *testing.T) {
	s := userSvc(t, "linux")
	want := [][]string{
		{"systemctl", "--user", "daemon-reload"},
		{"systemctl", "--user", "enable", "cilockd.service"},
		{"systemctl", "--user", "restart", "cilockd.service"},
	}
	for _, before := range []string{"", s.Path()} {
		r := &recorder{unit: unitAt(before, s.Path())}
		if err := s.Install(r.ops()); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(r.changed(), want) {
			t.Fatalf("commands %q", r.changed())
		}
	}
	got, _ := os.ReadFile(s.Path())
	if unit, _ := s.Render(); string(got) != unit {
		t.Fatal("unit on disk differs from the render")
	}
	if entries, _ := os.ReadDir(filepath.Dir(s.Path())); len(entries) != 1 {
		t.Fatalf("unit directory holds %d entries, want only the unit", len(entries))
	}
}

// When the manager loads cilockd.service from anywhere but the file this
// install writes (a unit in /etc/systemd/user, another XDG_CONFIG_HOME, or
// nowhere after the reload), nothing is enabled, restarted or disabled, a
// unit file this install created is taken back out, and uninstall keeps it.
func TestUserServiceSystemdActsOnlyOnTheUnitItWrote(t *testing.T) {
	other := "/etc/systemd/user/cilockd.service"
	for name, unit := range map[string]func(*UserService) func(bool) string{
		"other unit before": func(*UserService) func(bool) string { return unitAt(other, other) },
		"other unit after":  func(*UserService) func(bool) string { return unitAt("", other) },
		"none after reload": func(*UserService) func(bool) string { return unitAt("", "") },
	} {
		s := userSvc(t, "linux")
		r := &recorder{unit: unit(&s)}
		if err := s.Install(r.ops()); err == nil {
			t.Fatalf("%s: install passed", name)
		}
		for _, argv := range r.changed() {
			if argv[2] == "enable" || argv[2] == "restart" || argv[2] == "disable" {
				t.Fatalf("%s: install ran %q", name, argv)
			}
		}
		if _, err := os.Lstat(s.Path()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: a failed first install left its unit: %v", name, err)
		}
	}
	s := userSvc(t, "linux")
	if err := s.Install((&recorder{unit: unitAt("", s.Path())}).ops()); err != nil {
		t.Fatal(err)
	}
	r := &recorder{unit: unitAt(other, other)}
	if err := s.Uninstall(r.ops()); err == nil || len(r.changed()) != 0 {
		t.Fatalf("uninstall %v after %q, want a refusal before any change", err, r.changed())
	}
	if _, err := os.Lstat(s.Path()); err != nil {
		t.Fatalf("uninstall removed the unit: %v", err)
	}
}

func TestUserServiceSystemdInstallReportsAFailedStart(t *testing.T) {
	s := userSvc(t, "linux")
	r := &recorder{unit: unitAt("", s.Path()), fail: map[string]int{"systemctl --user restart cilockd.service": 1}}
	if err := s.Install(r.ops()); err == nil {
		t.Fatal("install passed while the service did not start")
	}
	if _, err := os.Lstat(s.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a failed first install left its unit: %v", err)
	}
	// It enabled the unit, so it disables it again.
	found := false
	for _, argv := range r.changed() {
		found = found || strings.Join(argv, " ") == "systemctl --user disable cilockd.service"
	}
	if !found {
		t.Fatalf("an enabled first install was not disabled: %q", r.changed())
	}
}

// A hand-written unit or a link at the path is left alone by both verbs.
func TestUserServiceSystemdLeavesWhatItDidNotWrite(t *testing.T) {
	for name, plant := range map[string]func(string) error{
		"hand-written": func(p string) error { return os.WriteFile(p, []byte("[Service]\nExecStart=/bin/true\n"), 0o644) },
		"link":         func(p string) error { return os.Symlink("/etc/passwd", p) },
	} {
		s := userSvc(t, "linux")
		if err := os.MkdirAll(filepath.Dir(s.Path()), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := plant(s.Path()); err != nil {
			t.Fatal(err)
		}
		before, _ := os.Readlink(s.Path())
		for verb, do := range map[string]func(ServiceOps) error{"install": s.Install, "uninstall": s.Uninstall} {
			r := &recorder{unit: unitAt(s.Path(), s.Path())}
			if err := do(r.ops()); err == nil || errors.Is(err, ErrUserServiceNotInstalled) {
				t.Fatalf("%s %s: %v, want a refusal", name, verb, err)
			}
			if c := r.changed(); len(c) != 0 {
				t.Fatalf("%s %s ran %q", name, verb, c)
			}
			if after, _ := os.Readlink(s.Path()); after != before {
				t.Fatalf("%s %s changed the path", name, verb)
			}
			if _, err := os.Lstat(s.Path()); err != nil {
				t.Fatalf("%s %s removed it: %v", name, verb, err)
			}
		}
	}
}

func TestUserServiceSystemdUninstall(t *testing.T) {
	s := userSvc(t, "linux")
	if err := s.Uninstall((&recorder{}).ops()); !errors.Is(err, ErrUserServiceNotInstalled) {
		t.Fatalf("uninstall with nothing installed or loaded: %v", err)
	}
	stop := [][]string{
		{"systemctl", "--user", "disable", "--now", "cilockd.service"},
		{"systemctl", "--user", "daemon-reload"},
	}
	if err := s.Install((&recorder{unit: unitAt("", s.Path())}).ops()); err != nil {
		t.Fatal(err)
	}
	r := &recorder{unit: unitAt(s.Path(), "")}
	if err := s.Uninstall(r.ops()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.changed(), stop) {
		t.Fatalf("commands %q", r.changed())
	}
	if _, err := os.Lstat(s.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unit still there: %v", err)
	}
	// File deleted while the manager still loads it from this path: still
	// stopped, never reported as not installed.
	r = &recorder{unit: unitAt(s.Path(), "")}
	if err := s.Uninstall(r.ops()); err != nil {
		t.Fatalf("uninstall of a loaded unit whose file is gone: %v", err)
	}
	if !reflect.DeepEqual(r.changed(), stop) {
		t.Fatalf("commands %q", r.changed())
	}
	// A disable that fails keeps the file.
	if err := s.Install((&recorder{unit: unitAt("", s.Path())}).ops()); err != nil {
		t.Fatal(err)
	}
	r = &recorder{unit: unitAt(s.Path(), s.Path()), fail: map[string]int{"systemctl --user disable --now cilockd.service": 1}}
	if err := s.Uninstall(r.ops()); err == nil {
		t.Fatal("uninstall passed while disable failed")
	}
	if _, err := os.Lstat(s.Path()); err != nil {
		t.Fatalf("unit removed after a failed disable: %v", err)
	}
}
