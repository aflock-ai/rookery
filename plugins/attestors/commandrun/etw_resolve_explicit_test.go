// jade:ring local

package commandrun

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
)

// os/exec's lookExtensions: an explicit path that already has an extension found in PATHEXT is the
// program, as it is. A step that names .\build.exe must fail when build.exe is missing, never run
// .\build.exe.exe from the checkout (review round 54).
func TestEtwResolveExplicitPathWithAPathExtExtensionIsNotExtended(t *testing.T) {
	for _, tc := range []struct {
		name, pathext string
		files         []string
		search        string
		want          string // "" when the lookup must fail
	}{
		{"missing exe, a doubled one present", "", []string{`work\build.exe.exe`}, `.\build.exe`, ""},
		{"upper-case extension", ".EXE", []string{`work\build.EXE.exe`}, `.\build.EXE`, ""},
		{"the file itself", "", []string{`work\build.exe`, `work\build.exe.exe`}, `.\build.exe`, `c:\root\work\build.exe`},
		{"no extension: the first extension that exists", "", []string{`work\build.exe`}, `.\build`, `c:\root\work\build.exe`},
		{"extension not in PATHEXT: extended", ".COM;.BAT", []string{`work\a.exe.com`}, `.\a.exe`, `c:\root\work\a.exe.com`},
		{"a name with a dot that is no extension of PATHEXT", "", []string{`work\foo.bar.exe`}, `.\foo.bar`, `c:\root\work\foo.bar.exe`},
		{"an absolute path", "", []string{`work\build.exe.exe`}, `c:\root\work\build.exe`, ""},
	} {
		f := newFakeFS()
		f.add(`c:\root`, tc.files...)
		f.dirs[`c:\root\work`] = true
		r := etwResolver{PathEnv: `C:\Windows\System32`, PathExt: tc.pathext, Dir: `c:\root\work`, Cwd: `c:\root\work`, NoDefaultCwd: true, Probe: f.probe}
		got, err := r.Resolve(tc.search)
		switch {
		case tc.want == "" && err == nil:
			t.Errorf("%s: %q resolved to %q, want a failure (the configured executable is absent)", tc.name, tc.search, got)
		case tc.want == "" && !errors.Is(err, fs.ErrNotExist):
			t.Errorf("%s: %q failed with %v, want not-exist", tc.name, tc.search, err)
		case tc.want != "" && (err != nil || !strings.EqualFold(got, tc.want)):
			t.Errorf("%s: %q = %q, %v; want %q", tc.name, tc.search, got, err, tc.want)
		}
	}
}
