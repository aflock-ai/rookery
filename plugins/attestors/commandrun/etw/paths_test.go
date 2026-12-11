// jade:ring local
package etw

import (
	"errors"
	"strings"
	"testing"
)

// Every redirector form becomes exactly the UNC path of the file, with the
// connection segments gone; a name that is not confidently a server and a share is
// not mapped at all.
func TestMapNTPathRedirectorForms(t *testing.T) {
	good := map[string]string{
		`\Device\Mup\server\share\tool.exe`:                                       `\\server\share\tool.exe`,
		`\Device\LanmanRedirector\server\share\a\b.h`:                             `\\server\share\a\b.h`,
		`\Device\LanmanRedirector\;Z:0000000000012345\server\share\tool.exe`:      `\\server\share\tool.exe`,
		`\Device\Mup\;LanmanRedirector\;Z:0000000000012345\server\share\tool.exe`: `\\server\share\tool.exe`,
		`\device\mup\;lanmanredirector\;y:000000000001abcd\srv\sh`:                `\\srv\sh`,
		`\Device\WebDavRedirector\host@SSL\DavWWWRoot\x.txt`:                      `\\host@SSL\DavWWWRoot\x.txt`,
		`\Device\Mup\server\share\;odd`:                                           `\\server\share\;odd`, // a later ';' is part of a name
	}
	for in, want := range good {
		got, ok := MapNTPath(nil, in)
		if !ok || got != want {
			t.Errorf("%q -> %q ok=%v, want %q", in, got, ok, want)
		}
		if !IsNetworkPath(got) {
			t.Errorf("%q mapped to %q, which IsNetworkPath does not call a network path", in, got)
		}
	}
	for _, in := range []string{`\Device\Mup\server`, `\Device\Mup\;LanmanRedirector\;Z:0000000000012345`,
		`\Device\LanmanRedirector\;Z:0000000000012345\server`, `\Device\Mup\\share`} {
		if got, ok := MapNTPath(nil, in); ok {
			t.Errorf("%q mapped to %q, want no path", in, got)
		}
	}
}

func TestMapNTPath(t *testing.T) {
	vols := []NTVolume{{Device: `\Device\HarddiskVolume3`, Drive: "C:"}, {Device: `\Device\HarddiskVolume12`, Drive: "D:"}}
	for name, want := range map[string]string{
		`\Device\HarddiskVolume3\w\a.txt`:     `C:\w\a.txt`,
		`\DEVICE\harddiskvolume12\x`:          `D:\x`,
		`\Device\Mup\srv\share\f`:             `\\srv\share\f`,
		`\Device\HarddiskVolume7\mnt\f`:       `\\?\GLOBALROOT\Device\HarddiskVolume7\mnt\f`,
		`\Device\HarddiskVolumeShadowCopy4\f`: `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy4\f`,
		`\Device\HarddiskVolume31\f`:          `\\?\GLOBALROOT\Device\HarddiskVolume31\f`, // not C: just because HarddiskVolume3 is a prefix
	} {
		got, ok := MapNTPath(vols, name)
		if !ok || got != want {
			t.Errorf("%s -> %q ok=%v, want %q", name, got, ok, want)
		}
	}
	for _, name := range []string{`\Device\NamedPipe\x`, `\Device\Afd\Endpoint`, `\Device\HarddiskVolume3`, ``} {
		if got, ok := MapNTPath(vols, name); ok {
			t.Errorf("%s was taken for a disk file: %q", name, got)
		}
	}
}

func TestExtendedPath(t *testing.T) {
	for in, want := range map[string]string{
		`C:\work\input.`: `\\?\C:\work\input.`,
		`\\srv\share\f`:  `\\?\UNC\srv\share\f`,
		`\\?\GLOBALROOT\Device\HarddiskVolume7\f`: `\\?\GLOBALROOT\Device\HarddiskVolume7\f`,
		`relative.txt`: `relative.txt`,
	} {
		if got := ExtendedPath(in); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
}

// Every form of a share is network, and nothing local is.
func TestIsNetworkPath(t *testing.T) {
	vols := []NTVolume{{Device: `\Device\HarddiskVolume3`, Drive: "C:"}}
	network := map[string]string{
		"unc":                   `\\server\share\f`,
		"extended unc":          `\\?\UNC\server\share\f`,
		"device unc":            `\\.\UNC\server\share\f`,
		"globalroot mup":        `\\?\GLOBALROOT\Device\Mup\server\share\f`,
		"globalroot redirector": `\\?\GLOBALROOT\Device\LanmanRedirector\;Z:0000000000012345\server\share\f`,
		"nt mup":                `\Device\Mup\server\share\f`,
		"nt redirector":         `\Device\LanmanRedirector\;Z:0000000000012345\server\share\f`,
	}
	for form, p := range network {
		if !IsNetworkPath(p) {
			t.Errorf("%s: %s is not network", form, p)
		}
	}
	// A kernel name on a share or a mapped drive maps to a network path.
	for _, name := range []string{`\Device\Mup\server\share\f`, `\Device\LanmanRedirector\;Z:0000000000012345\server\share\f`, `\Device\WebDavRedirector\;Y:0000000000012345\host\f`} {
		got, ok := MapNTPath(vols, name)
		if !ok || !IsNetworkPath(got) {
			t.Errorf("%s -> %q ok=%v: not a network path", name, got, ok)
		}
	}
	for _, p := range []string{`C:\w\f`, `\\?\C:\w\f`, `\\?\GLOBALROOT\Device\HarddiskVolume7\f`, `relative`, ``} {
		if IsNetworkPath(p) {
			t.Errorf("%q is local", p)
		}
	}
}

func TestSplitExtended(t *testing.T) {
	cases := map[string]struct {
		root  string
		comps []string
		ok    bool
	}{
		`C:\a\b\c.txt`: {`\\?\C:\`, []string{"a", "b", "c.txt"}, true},
		`\\?\C:\a\b`:   {`\\?\C:\`, []string{"a", "b"}, true},
		`\\?\GLOBALROOT\Device\HarddiskVolume7\mnt\f`: {`\\?\GLOBALROOT\Device\HarddiskVolume7\`, []string{"mnt", "f"}, true},
		`C:\`:                                   {`\\?\C:\`, nil, true},
		`relative\x`:                            {"", nil, false},
		`\\?\GLOBALROOT\Device\HarddiskVolume7`: {"", nil, false},
	}
	for in, want := range cases {
		root, comps, ok := SplitExtended(in)
		if ok != want.ok || root != want.root || strings.Join(comps, "/") != strings.Join(want.comps, "/") {
			t.Errorf("%s -> (%q, %v, %v), want (%q, %v, %v)", in, root, comps, ok, want.root, want.comps, want.ok)
		}
	}
}

// A name Win32 reads as another is refused by its text: a stream, a trailing dot or
// space, a reserved device name with or without an extension, in any component.
func TestLaunchPathSyntaxRefusesWhatWin32ReadsAsAnother(t *testing.T) {
	bad := []string{
		`C:\d\x.exe.`, `C:\d\x.exe `, `C:\d.\x.exe`, `C:\d \x.exe`, `C:\d\.`, `C:\d\x.exe..`,
		`C:\d\tool.exe:evil`, `C:\d\tool.exe:evil:$DATA`, `C:\d:s\tool.exe`, `C:\d\tool::$DATA`,
		`C:\d\con`, `C:\d\CON.exe`, `C:\d\nul.txt`, `C:\d\Aux`, `C:\d\prn.x.exe`, `C:\d\com1`, `C:\d\COM9.exe`, `C:\d\lpt5`, `C:\d\lpt9.cmd`,
		`C:\con\x.exe`, `C:\d\conin$`, `C:\d\CONOUT$.exe`, `C:\d\nul .txt`,
		`\\?\C:\d\x.exe.`, `\\?\C:\d\x.exe:evil`,
		"C:\\d\\com\u00b9.exe", "C:\\d\\LPT\u00b2",
	}
	for _, p := range bad {
		if err := LaunchPathSyntax(p); !errors.Is(err, ErrPathInterpretation) {
			t.Errorf("%q: %v, want ErrPathInterpretation", p, err)
		}
	}
	good := []string{
		`C:\d\x.exe`, `C:\d\x.y.exe`, `C:\Program Files\Go\bin\go.exe`, `C:\d\com10.exe`, `C:\d\console.exe`, `C:\d\nulx`, `C:\d\lpt0`, `C:\d\a b\c.exe`,
		`C:\`, `\\?\C:\d\x.exe`, `\\?\GLOBALROOT\Device\HarddiskVolume3\d\x.exe`,
	}
	for _, p := range good {
		if err := LaunchPathSyntax(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
}

// The key file that must stay unreadable to the build is inside a working directory when its
// path is the directory or below it, compared as Windows does; a sibling that shares a
// prefix is not inside.
func TestPathInside(t *testing.T) {
	in := [][2]string{
		{`C:\w`, `C:\w\key.pem`}, {`C:\w`, `c:\W\Sub\key.pem`}, {`C:\w\`, `C:\w\key.pem`}, {`C:\w`, `C:/w/key.pem`},
		{`C:\w`, `C:\w`}, {`\\?\C:\w`, `C:\w\key.pem`}, {`C:\w`, `\\?\C:\w\a\b`},
	}
	for _, c := range in {
		if !PathInside(c[0], c[1]) {
			t.Errorf("%q should be inside %q", c[1], c[0])
		}
	}
	out := [][2]string{
		{`C:\w`, `C:\work\key.pem`}, {`C:\w\sub`, `C:\w\key.pem`}, {`C:\w`, `D:\w\key.pem`}, {`C:\w`, `key.pem`}, {`C:\w`, ``},
		{``, `C:\w\key.pem`}, {`C:`, `C:\w`},
	}
	for _, c := range out {
		if PathInside(c[0], c[1]) {
			t.Errorf("%q should not be inside %q", c[1], c[0])
		}
	}
}
