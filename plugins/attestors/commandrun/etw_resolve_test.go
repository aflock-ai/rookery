// jade:ring local
package commandrun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/etw"
)

// fakeFS is a file system of files, directories, links and a share (anything
// starting \\), keyed by lower-cased absolute path, that counts what it was asked.
// errIsDir is what the real probe says of a directory: it is there, and not a file.
var errIsDir = fmt.Errorf("is a directory: %w", etw.ErrNotAFile)

type fakeFS struct {
	files, dirs, links map[string]bool
	asked              []string
}

func newFakeFS() *fakeFS {
	return &fakeFS{files: map[string]bool{}, dirs: map[string]bool{}, links: map[string]bool{}}
}

func (f *fakeFS) probe(p string) error {
	f.asked = append(f.asked, p)
	l := strings.ToLower(p)
	switch {
	case strings.HasPrefix(l, `\\?\volume{`):
		return etw.ErrUnsupportedPath
	case strings.HasPrefix(l, `\\`):
		return etw.ErrNetworkPath
	case f.links[l]:
		return etw.ErrReparsePoint
	case f.dirs[l]:
		return errIsDir // os/exec's chkStat: a directory is not an executable
	case f.files[l]:
		return nil
	}
	return fs.ErrNotExist
}

func (f *fakeFS) add(root string, rels ...string) {
	for _, r := range rels {
		p := strings.ToLower(root + `\` + strings.TrimRight(r, `\`))
		if strings.HasSuffix(r, `\`) {
			f.dirs[p] = true
		} else {
			f.files[p] = true
		}
	}
}

// lookPathTest is os/exec's lookPathTest (go1.27.4 lp_windows_test.go), with the
// same names, files, PATH, PATHEXT, searchFor, want and wantErr.
type lookPathTest struct {
	name      string
	PATHEXT   string
	files     []string
	PATH      []string // nil: every parent directory of the files
	searchFor string
	want      string
	wantErr   error
	noDefault bool // NoDefaultCurrentDirectoryInExePath set
}

// os/exec's lookPathTests, unchanged except where noted.
var lookPathTests = []lookPathTest{
	{name: "first match", files: []string{`p1\a.exe`, `p2\a.exe`, `p2\a`}, searchFor: `a`, want: `p1\a.exe`},
	{name: "dirs with extensions", files: []string{`p1.dir\a`, `p2.dir\a.exe`}, searchFor: `a`, want: `p2.dir\a.exe`},
	{name: "first with extension", files: []string{`p1\a.exe`, `p2\a.exe`}, searchFor: `a.exe`, want: `p1\a.exe`},
	{name: "specific name", files: []string{`p1\a.exe`, `p2\b.exe`}, searchFor: `b`, want: `p2\b.exe`},
	{name: "no extension", files: []string{`p1\b`, `p2\a`}, searchFor: `a`, wantErr: exec.ErrNotFound},
	{name: "directory, no extension", files: []string{`p1\a.exe`, `p2\a.exe`}, searchFor: `p2\a`, want: `p2\a.exe`},
	{name: "no match", files: []string{`p1\a.exe`, `p2\a.exe`}, searchFor: `b`, wantErr: exec.ErrNotFound},
	{name: "no match with dir", files: []string{`p1\b.exe`, `p2\a.exe`}, searchFor: `p2\b`, wantErr: exec.ErrNotFound},
	{name: "extensionless file in CWD ignored", files: []string{`a`, `p1\a.exe`, `p2\a.exe`}, searchFor: `a`, want: `p1\a.exe`},
	{name: "extensionless file in PATH ignored", files: []string{`p1\a`, `p2\a.exe`}, searchFor: `a`, want: `p2\a.exe`},
	{name: "specific extension", files: []string{`p1\a.exe`, `p2\a.bat`}, searchFor: `a.bat`, want: `p2\a.bat`},
	{name: "mismatched extension", files: []string{`p1\a.exe`, `p2\a.exe`}, searchFor: `a.com`, wantErr: exec.ErrNotFound},
	{name: "doubled extension", files: []string{`p1\a.exe.exe`}, searchFor: `a.exe`, want: `p1\a.exe.exe`},
	{name: "extension not in PATHEXT", PATHEXT: `.COM;.BAT`, files: []string{`p1\a.exe`, `p2\a.exe`}, searchFor: `a.exe`, want: `p1\a.exe`},
	{name: "first allowed by PATHEXT", PATHEXT: `.COM;.EXE`, files: []string{`p1\a.bat`, `p2\a.exe`}, searchFor: `a`, want: `p2\a.exe`},
	{name: "first directory containing a PATHEXT match", PATHEXT: `.COM;.EXE;.BAT`, files: []string{`p1\a.bat`, `p2\a.exe`}, searchFor: `a`, want: `p1\a.bat`},
	{name: "first PATHEXT entry", PATHEXT: `.COM;.EXE;.BAT`, files: []string{`p1\a.bat`, `p1\a.exe`, `p2\a.bat`, `p2\a.exe`}, searchFor: `a`, want: `p1\a.exe`},
	{name: "ignore dir with PATHEXT extension", files: []string{`a.exe\`}, searchFor: `a`, wantErr: exec.ErrNotFound},
	// os/exec's case lists PATH `p` with a.bat in the current directory and passes under its own
	// environment; here NoDefaultCurrentDirectoryInExePath is set so the current directory is out
	// of the search, which is the case's point (an empty PATH entry and a current-directory file).
	{name: "ignore empty PATH entry", files: []string{`a.bat`, `p\a.bat`}, PATH: []string{``, `p`}, searchFor: `a`, want: `p\a.bat`, noDefault: true},
	{name: "return ErrDot if found by a different absolute path", files: []string{`p1\a.bat`, `p2\a.bat`}, PATH: []string{`.\p1`, `p2`}, searchFor: `a`, want: `p1\a.bat`, wantErr: exec.ErrDot},
	{name: "suppress ErrDot if also found in absolute path", files: []string{`p1\a.bat`, `p2\a.bat`}, PATH: []string{`.\p1`, `p1`, `p2`}, searchFor: `a`, want: `p1\a.bat`},
}

const etwTestRoot = `c:\root`

// makePATH is os/exec's: relative entries stay relative, the empty string is an empty entry.
func makePATH(root string, dirs []string) string {
	var paths []string
	for _, d := range dirs {
		switch {
		case d == "":
			paths = append(paths, "")
		case d == "." || (len(d) >= 2 && d[0] == '.' && d[1] == '\\'):
			paths = append(paths, strings.TrimPrefix(d, `.\`))
		default:
			paths = append(paths, root+`\`+d)
		}
	}
	return strings.Join(paths, ";")
}

func TestETWLookPathMatchesOsExec(t *testing.T) {
	for _, tt := range lookPathTests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeFS()
			f.add(etwTestRoot, tt.files...)
			var pathVar string
			if tt.PATH == nil {
				var dirs []string
				seen := map[string]bool{}
				for _, file := range tt.files {
					d := etwTestRoot
					if i := strings.LastIndex(strings.TrimRight(file, `\`), `\`); i >= 0 {
						d = etwTestRoot + `\` + strings.TrimRight(file, `\`)[:i]
					}
					if strings.HasSuffix(file, `\`) {
						d = etwTestRoot + `\` + strings.TrimRight(file, `\`)
					}
					if !seen[d] {
						seen[d] = true
						dirs = append(dirs, d)
					}
				}
				pathVar = strings.Join(dirs, ";")
			} else {
				pathVar = makePATH(etwTestRoot, tt.PATH)
			}
			r := etwResolver{PathEnv: pathVar, PathExt: tt.PATHEXT, Dir: etwTestRoot, Cwd: etwTestRoot, NoDefaultCwd: tt.noDefault, Probe: f.probe}
			got, err := r.Resolve(tt.searchFor)
			if len(got) > len(etwTestRoot) && strings.EqualFold(got[:len(etwTestRoot)+1], etwTestRoot+`\`) {
				got = got[len(etwTestRoot)+1:]
			}
			if !strings.EqualFold(got, tt.want) {
				t.Errorf("Resolve(%q) = %q, want %q (err %v)", tt.searchFor, got, tt.want, err)
			}
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("Resolve(%q) error = %v, want %v", tt.searchFor, err, tt.wantErr)
			}
		})
	}
}

// The two cases the review found: a PATH entry that is quoted around a semicolon
// is one directory, and a current directory that is also an absolute PATH entry is
// not an ErrDot.
func TestETWLookPathReviewCases(t *testing.T) {
	f := newFakeFS()
	f.files[`c:\sdk\cl.exe`] = true // the older compiler the split would find
	f.files[`c:\sdk;2026\bin\cl.exe`] = true
	f.files[`c:\windows\system32\cl.exe`] = true
	r := etwResolver{PathEnv: `"C:\SDK;2026\bin";C:\Windows\System32`, PathExt: ".EXE", Dir: `c:\work`, Cwd: `c:\work`, Probe: f.probe}
	got, err := r.Resolve("cl")
	if err != nil || !strings.EqualFold(got, `c:\sdk;2026\bin\cl.exe`) {
		t.Errorf("the quoted PATH entry: %q, %v; the 2026 cl.exe must be chosen", got, err)
	}
	for _, a := range f.asked {
		if strings.EqualFold(a, `c:\sdk\cl.exe`) {
			t.Errorf("the split-off directory C:\\SDK was probed")
		}
	}

	g := newFakeFS()
	g.files[`c:\tools\tool.exe`] = true
	for _, cwdIsDir := range []bool{true, false} {
		r2 := etwResolver{PathEnv: `C:\Tools;C:\Windows\System32`, PathExt: ".EXE", Dir: `C:\Tools`, Cwd: `C:\Tools`, Probe: g.probe}
		if !cwdIsDir {
			r2.Cwd = `C:\elsewhere`
		}
		got, err := r2.Resolve("tool")
		if err != nil || !strings.EqualFold(got, `c:\tools\tool.exe`) {
			t.Errorf("C:\\Tools as the current directory and an absolute PATH entry: %q, %v (no ErrDot)", got, err)
		}
	}
	// NoDefaultCurrentDirectoryInExePath: the current directory is not searched at all.
	h := newFakeFS()
	h.files[`c:\checkout\git.exe`] = true
	h.files[`c:\windows\system32\git.exe`] = true
	r3 := etwResolver{PathEnv: `C:\Windows\System32`, PathExt: ".EXE", Dir: `C:\checkout`, Cwd: `C:\checkout`, NoDefaultCwd: true, Probe: h.probe}
	if got, err := r3.Resolve("git"); err != nil || !strings.EqualFold(got, `c:\windows\system32\git.exe`) {
		t.Errorf("NoDefaultCurrentDirectoryInExePath: %q, %v", got, err)
	}
	r3.NoDefaultCwd = false
	if _, err := r3.Resolve("git"); !errors.Is(err, exec.ErrDot) {
		t.Errorf("without it, the checkout's git.exe is an ErrDot: %v", err)
	}
}

// A link is refused wherever the lookup finds it, an explicit path is relative to
// the working directory and never to the caller's, a share is refused as a command
// and is not searched as a PATH entry, and a link on PATH is a refusal, not a pass.
func TestETWResolveRefusesLinksAndSharesAndUsesTheWorkingDirectory(t *testing.T) {
	f := newFakeFS()
	f.files[`c:\caller\build.exe`] = true
	f.files[`c:\project\build.exe`] = true
	f.files[`c:\project\sub\x.exe`] = true
	f.files[`c:\sys\tool.exe`] = true
	f.links[`c:\linked\bad.exe`] = true
	f.links[`c:\project\sharecmd.exe`] = true
	r := etwResolver{PathEnv: `c:\sys;c:/linked`, PathExt: ".EXE", Dir: `c:\project`, Probe: f.probe}
	for in, want := range map[string]string{
		`.\build.exe`:      `c:\project\build.exe`,
		`sub/x`:            `c:\project\sub\x.exe`,
		`.\sub\..\build`:   `c:\project\build.exe`,
		`c:\project\build`: `c:\project\build.exe`,
		`tool`:             `c:\sys\tool.exe`,
	} {
		got, err := r.Resolve(in)
		if err != nil || !strings.EqualFold(got, want) {
			t.Errorf("%q -> %q, %v; want %q", in, got, err, want)
		}
	}
	for _, a := range f.asked {
		if strings.HasPrefix(strings.ToLower(a), `c:\caller`) {
			t.Errorf("the caller's directory was probed: %q", a)
		}
	}
	for _, in := range []string{`d:tool.exe`, `..\..\..\x.exe`} {
		if _, err := r.Resolve(in); err == nil {
			t.Errorf("%q resolved", in)
		}
	}
	for _, in := range []string{`.\sharecmd.exe`, `bad`} {
		if _, err := r.Resolve(in); !errors.Is(err, etw.ErrReparsePoint) {
			t.Errorf("%q: err = %v, want ErrReparsePoint", in, err)
		}
	}
	if _, err := r.Resolve(`\\server\share\tool.exe`); !errors.Is(err, etw.ErrNetworkPath) {
		t.Errorf("a UNC command: %v", err)
	}
	f.asked = nil
	if got, err := (etwResolver{PathEnv: `c:\sys;\\server\share`, PathExt: ".EXE", Dir: `c:\project`, Probe: f.probe}).Resolve("tool"); err != nil || !strings.EqualFold(got, `c:\sys\tool.exe`) {
		t.Errorf("a UNC PATH entry: %q, %v", got, err)
	}
	for _, a := range f.asked {
		if strings.HasPrefix(a, `\\`) {
			t.Errorf("the probe was asked about %q, on a share", a)
		}
	}
	// A normalized PATH entry: forward slashes, dots and a missing directory.
	g := newFakeFS()
	g.files[`c:\toolchain\bin\tool.exe`] = true
	if got, err := (etwResolver{PathEnv: `c:/missing/../toolchain/./bin//;d:/nope`, PathExt: ".EXE", Dir: `c:\work`, Probe: g.probe}).Resolve("tool"); err != nil || !strings.EqualFold(got, `c:\toolchain\bin\tool.exe`) {
		t.Errorf("a normalized entry: %q, %v", got, err)
	}
}

// The port is of one version of one file; a Go update must re-check it.
func TestETWLookPathPortPinsTheToolchainFile(t *testing.T) {
	const want = "b43699d7c9c5fa2cfe82edb55be04b509619232ad514a34a11c481d43290a6fd" // go1.27.4 src/os/exec/lp_windows.go
	b, err := os.ReadFile(filepath.Join(runtime.GOROOT(), "src", "os", "exec", "lp_windows.go"))
	if err != nil {
		t.Skipf("the toolchain source is not here (%v)", err)
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("src/os/exec/lp_windows.go is now %s (%s), not the %s etw_resolve.go ported: re-read lookPathExts, findExecutable and "+
			"pathExt against the port (and filepath's splitList), update the port and its header, then this hash", got, runtime.Version(), want)
	}
}

// A PATH entry "D:" or "D:dir" means that drive's current directory: it is never
// joined to the drive root (which would pick a different executable), and a hit
// behind one is a refusal, since the file it may hold would have run first; after
// the hit it changes nothing.
func TestETWResolveSkipsDriveRelativePathEntries(t *testing.T) {
	f := newFakeFS()
	f.files[`d:\tool.exe`] = true
	f.files[`d:\dir\tool.exe`] = true
	f.files[`c:\real\tool.exe`] = true
	r := etwResolver{PathEnv: `D:;D:dir;c:\real`, PathExt: ".EXE", Dir: `c:\work`, Probe: f.probe}
	if got, err := r.Resolve("tool"); !errors.Is(err, etw.ErrUnsearchable) || got != "" {
		t.Fatalf("%q, %v; want a refusal behind a drive-relative entry", got, err)
	}
	r.PathEnv = `c:\real;D:;D:dir`
	got, err := r.Resolve("tool")
	if err != nil || !strings.EqualFold(got, `c:\real\tool.exe`) {
		t.Fatalf("%q, %v; want c:\\real\\tool.exe", got, err)
	}
	for _, a := range f.asked {
		if strings.HasPrefix(strings.ToLower(a), `d:`) {
			t.Errorf("the drive root was probed for a drive-relative entry: %q", a)
		}
	}
}

// A path Windows would read as another file is a refusal, like a link: it is not
// "not found", and no other candidate stands in for it.
func TestEtwResolveRefusesAPathWindowsReadsAsAnother(t *testing.T) {
	f := newFakeFS()
	f.add(`c:\project`, `x.exe`, `x.exe.`)
	probe := func(p string) error {
		if err := etw.LaunchPathSyntax(p); err != nil {
			return err
		}
		return f.probe(p)
	}
	r := etwResolver{PathExt: ".EXE", Dir: `c:\project`, Probe: probe}
	for _, in := range []string{`.\x.exe.`, `.\x.exe `, `.\con`, `.\nul.exe`, `.\x.exe:evil`, `c:\project\x.exe.`} {
		if _, err := r.Resolve(in); !errors.Is(err, etw.ErrPathInterpretation) {
			t.Errorf("%q: err = %v, want ErrPathInterpretation", in, err)
		}
	}
	if got, err := r.Resolve(`.\x.exe`); err != nil || !strings.EqualFold(got, `c:\project\x.exe`) {
		t.Errorf(".\\x.exe: %q %v", got, err)
	}
}

// A PATH entry the tracer will not search (a share, a mapped network drive, a drive's
// current directory) that comes before a local hit makes the lookup ambiguous: the
// file it may hold would have run first, so enabling the trace must not pick another
// compiler. After the hit, or with nothing found, it changes nothing.
func TestEtwResolveRefusesAHitBehindAPathEntryItWillNotSearch(t *testing.T) {
	f := newFakeFS()
	f.add(`c:\legacy`, `cl.exe`)
	f.add(`c:\local`, `cl.exe`)
	probe := func(p string) error {
		if strings.HasPrefix(strings.ToLower(p), `z:\`) {
			return etw.ErrNetworkPath // a mapped network drive
		}
		return f.probe(p)
	}
	for _, pe := range []string{`\\buildshare\tools;c:\legacy`, `z:\tools;c:\legacy`, `d:;c:\legacy`, `d:tools;c:\legacy`, `c:\nothere;\\buildshare\tools;c:\legacy`} {
		r := etwResolver{PathEnv: pe, PathExt: ".EXE", Dir: `c:\project`, Probe: probe}
		got, err := r.Resolve("cl")
		if !errors.Is(err, etw.ErrUnsearchable) || got != "" {
			t.Errorf("PATH %q: %q, %v, want a refusal (ErrUnsearchable)", pe, got, err)
		}
	}
	for _, pe := range []string{`c:\legacy;\\buildshare\tools`, `c:\legacy;z:\tools`, `c:\legacy`} {
		r := etwResolver{PathEnv: pe, PathExt: ".EXE", Dir: `c:\project`, Probe: probe}
		if got, err := r.Resolve("cl"); err != nil || !strings.EqualFold(got, `c:\legacy\cl.exe`) {
			t.Errorf("PATH %q: %q, %v, want c:\\legacy\\cl.exe", pe, got, err)
		}
	}
	r := etwResolver{PathEnv: `\\buildshare\tools;c:\legacy`, PathExt: ".EXE", Dir: `c:\project`, Probe: probe}
	if _, err := r.Resolve("nothing"); errors.Is(err, etw.ErrUnsearchable) {
		t.Errorf("a name found nowhere is not a share refusal: %v", err)
	}
	// The way out the message names: the local file by its absolute path.
	if got, err := r.Resolve(`c:\local\cl.exe`); err != nil || !strings.EqualFold(got, `c:\local\cl.exe`) {
		t.Errorf("absolute path: %q, %v", got, err)
	}
}

// A path the probe could not check is not a miss: a command spelled that way is a
// refusal, not "not found", and not another file.
func TestEtwResolveRefusesAVolumeGUIDPath(t *testing.T) {
	f := newFakeFS()
	f.add(`c:\legacy`, `cl.exe`)
	r := etwResolver{PathExt: ".EXE", Dir: `c:\project`, Probe: f.probe}
	for _, pe := range []string{`\\?\Volume{0a1b2c3d-0000-0000-0000-100000000000}\tools;c:\legacy`, `c:\nothere;\\?\Volume{0a1b2c3d-0000-0000-0000-100000000000}\tools;c:\legacy`} {
		pr := etwResolver{PathEnv: pe, PathExt: ".EXE", Dir: `c:\project`, Probe: f.probe}
		if got, err := pr.Resolve("cl"); !errors.Is(err, etw.ErrUnsearchable) || got != "" {
			t.Errorf("PATH %q: %q, %v, want a refusal (ErrUnsearchable)", pe, got, err)
		}
	}
	if _, err := r.Resolve(`\\?\Volume{0a1b2c3d-0000-0000-0000-100000000000}\tools\cl.exe`); !errors.Is(err, etw.ErrUnsupportedPath) {
		t.Errorf("an explicit volume GUID path: %v, want ErrUnsupportedPath", err)
	}
}

// The working directory and cilock's own directory each hold tool.exe, and the working
// directory is also an absolute PATH entry: the working directory's file is the PATH
// hit, but os/exec would have found the other one first, so it is ErrDot, not a run.
func TestEtwResolveSeesEveryCurrentDirectoryHit(t *testing.T) {
	f := newFakeFS()
	f.add(`c:\work`, `tool.exe`)
	f.add(`c:\launcher`, `tool.exe`)
	r := etwResolver{PathEnv: `c:\work`, PathExt: ".EXE", Dir: `c:\work`, Cwd: `c:\launcher`, Probe: f.probe}
	if got, err := r.Resolve("tool"); !errors.Is(err, exec.ErrDot) {
		t.Errorf("%q, %v, want ErrDot", got, err)
	}
	// With only the working directory holding it, the PATH entry clears it, as before.
	g := newFakeFS()
	g.add(`c:\work`, `tool.exe`)
	r = etwResolver{PathEnv: `c:\work`, PathExt: ".EXE", Dir: `c:\work`, Cwd: `c:\launcher`, Probe: g.probe}
	if got, err := r.Resolve("tool"); err != nil || !strings.EqualFold(got, `c:\work\tool.exe`) {
		t.Errorf("%q, %v, want c:\\work\\tool.exe", got, err)
	}
}

// A relative PATH entry is relative to cilock's own directory as os/exec resolves it, as well as
// to the directory the command runs in: a compiler there is the ErrDot, not a run of the next entry.
func TestEtwResolveRelativePathEntryIsAlsoSearchedFromCilocksDirectory(t *testing.T) {
	f := newFakeFS()
	f.add(`c:\launcher`, `bin\cl.exe`)
	f.add(`c:\tools`, `cl.exe`)
	r := etwResolver{PathEnv: `bin;c:\tools`, PathExt: ".EXE", Dir: `c:\work`, Cwd: `c:\launcher`, Probe: f.probe}
	if got, err := r.Resolve("cl"); !errors.Is(err, exec.ErrDot) {
		t.Errorf("%q, %v, want ErrDot", got, err)
	}
	// With nothing under the launcher, the absolute entry runs.
	g := newFakeFS()
	g.add(`c:\tools`, `cl.exe`)
	r = etwResolver{PathEnv: `bin;c:\tools`, PathExt: ".EXE", Dir: `c:\work`, Cwd: `c:\launcher`, Probe: g.probe}
	if got, err := r.Resolve("cl"); err != nil || !strings.EqualFold(got, `c:\tools\cl.exe`) {
		t.Errorf("%q, %v, want c:\\tools\\cl.exe", got, err)
	}
}

// A file the probe could not check (access denied for the build's identity) is not a miss:
// an explicit path says so instead of "file does not exist", and a PATH hit behind such a
// candidate is a refusal, not another file.
func TestEtwResolveAccessDeniedIsNotAMiss(t *testing.T) {
	f := newFakeFS()
	f.add(`c:\legacy`, `cl.exe`)
	denied := func(p string) error {
		if strings.HasPrefix(strings.ToLower(p), `c:\secret`) {
			return fs.ErrPermission
		}
		return f.probe(p)
	}
	r := etwResolver{PathExt: ".EXE", Dir: `c:\work`, Probe: denied}
	_, err := r.Resolve(`c:\secret\lk.cmd`)
	if !errors.Is(err, fs.ErrPermission) || strings.Contains(err.Error(), "does not exist") {
		t.Errorf("an explicit path that could not be checked: %v", err)
	}
	r = etwResolver{PathEnv: `c:\secret;c:\legacy`, PathExt: ".EXE", Dir: `c:\work`, Probe: denied}
	if got, err := r.Resolve("cl"); !errors.Is(err, etw.ErrUnsearchable) || got != "" {
		t.Errorf("%q, %v, want a refusal (ErrUnsearchable)", got, err)
	}
	r = etwResolver{PathEnv: `c:\legacy;c:\secret`, PathExt: ".EXE", Dir: `c:\work`, Probe: denied}
	if got, err := r.Resolve("cl"); err != nil || !strings.EqualFold(got, `c:\legacy\cl.exe`) {
		t.Errorf("%q, %v", got, err)
	}
}

// A sharing violation (or any error other than a confirmed miss) on an earlier toolchain directory
// is not a miss: the look did not happen, so a compiler in a later PATH entry is not what may be
// run (review round 36, C3). A directory and a missing file still let the lookup go on.
func TestEtwResolveSharingViolationBeforeAValidCompilerIsNotAMiss(t *testing.T) {
	f := newFakeFS()
	f.add(`c:\second`, `cl.exe`)
	f.dirs[`c:\dirlike\cl.exe`] = true
	sharing := fmt.Errorf("open c:\\first\\cl.exe: %w", syscall.Errno(32)) // ERROR_SHARING_VIOLATION
	probe := func(p string) error {
		if strings.HasPrefix(strings.ToLower(p), `c:\first`) {
			return sharing
		}
		return f.probe(p)
	}
	r := etwResolver{PathEnv: `c:\first;c:\second`, PathExt: ".EXE", Dir: `c:\work`, Probe: probe}
	if got, err := r.Resolve("cl"); !errors.Is(err, etw.ErrUnsearchable) || got != "" {
		t.Errorf("a sharing violation before a valid second compiler: %q, %v, want a refusal (ErrUnsearchable)", got, err)
	}
	// An unrelated error of any other kind is no different.
	r = etwResolver{PathEnv: `c:\first;c:\second`, PathExt: ".EXE", Dir: `c:\work`, Probe: func(p string) error {
		if strings.HasPrefix(strings.ToLower(p), `c:\first`) {
			return errors.New("the volume went away")
		}
		return f.probe(p)
	}}
	if got, err := r.Resolve("cl"); !errors.Is(err, etw.ErrUnsearchable) || got != "" {
		t.Errorf("an I/O error before a valid second compiler: %q, %v, want a refusal", got, err)
	}
	// A directory named cl.exe and a missing file are confirmed answers: the lookup goes on.
	r = etwResolver{PathEnv: `c:\dirlike;c:\missing;c:\second`, PathExt: ".EXE", Dir: `c:\work`, Probe: f.probe}
	if got, err := r.Resolve("cl"); err != nil || !strings.EqualFold(got, `c:\second\cl.exe`) {
		t.Errorf("a directory and a missing file before the compiler: %q, %v", got, err)
	}
}

// An explicit path with no extension probes build.com before build.exe. When build.com could not be
// checked (access denied for the build's identity) and build.exe is there, the lookup does not pick
// build.exe: it is not known which of them would have run (review round 37, C3). A missing build.com
// still lets build.exe run.
func TestEtwResolveExplicitPathBehindAnUncheckedCandidate(t *testing.T) {
	f := newFakeFS()
	f.add(`c:\work`, `build.exe`)
	denied := func(p string) error {
		if strings.EqualFold(p, `c:\work\build.com`) {
			return fs.ErrPermission
		}
		return f.probe(p)
	}
	r := etwResolver{PathExt: ".COM;.EXE", Dir: `c:\work`, Probe: denied}
	for _, name := range []string{`.\build`, `c:\work\build`} {
		if got, err := r.Resolve(name); err == nil || got != "" || !errors.Is(err, etw.ErrUnsearchable) {
			t.Errorf("%s with build.com unchecked and build.exe present: %q, %v, want a refusal (ErrUnsearchable)", name, got, err)
		}
	}
	r = etwResolver{PathExt: ".COM;.EXE", Dir: `c:\work`, Probe: f.probe}
	if got, err := r.Resolve(`.\build`); err != nil || !strings.EqualFold(got, `c:\work\build.exe`) {
		t.Errorf("build.com missing, build.exe present: %q, %v", got, err)
	}
	unsupported := func(p string) error {
		if strings.EqualFold(p, `c:\work\build.com`) {
			return etw.ErrUnsupportedPath
		}
		return f.probe(p)
	}
	r = etwResolver{PathExt: ".COM;.EXE", Dir: `c:\work`, Probe: unsupported}
	if got, err := r.Resolve(`.\build`); !errors.Is(err, etw.ErrUnsupportedPath) || got != "" {
		t.Errorf("build.com unsupported, build.exe present: %q, %v, want a refusal", got, err)
	}
}

// A traced run starts the resolved path but keeps the caller's name as argv[0], as an untraced run
// does (review round 38, C3).
func TestEtwCommandKeepsTheSuppliedNameAsArgv0(t *testing.T) {
	c := etwCommand(context.Background(), `c:\work\tool.exe`, "tool.exe", []string{"-x", "y"})
	if c.Path != `c:\work\tool.exe` {
		t.Errorf("Path = %q, want the resolved path", c.Path)
	}
	if want := []string{"tool.exe", "-x", "y"}; strings.Join(c.Args, "|") != strings.Join(want, "|") {
		t.Errorf("Args = %q, want %q", c.Args, want)
	}
}
