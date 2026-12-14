// jade:ring nightly
//go:build windows

package etw

import (
	"crypto"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// ReadNoReparse hashes a plain file through the walk's handle, reports a directory and a volume
// root as directories with no digest, and refuses every link, at the leaf or above it, as
// ErrReparsePoint. B's measured test that no SMB connection is made through a link needs an ETW
// session and arrives with it (slice 7 of the plan in cilock-windows-etw-tracer.md).
func TestRealHostReadNoReparseHashesThroughTheWalk(t *testing.T) {
	dir := t.TempDir()
	sha := []cryptoutil.DigestValue{{Hash: crypto.SHA256}}
	realDir := filepath.Join(dir, "realdir")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(realDir, "in.txt")
	if err := os.WriteFile(real, []byte("alpha"), 0o600); err != nil {
		t.Fatal(err)
	}
	want, err := cryptoutil.CalculateDigestSetFromBytes([]byte("alpha"), sha)
	if err != nil {
		t.Fatal(err)
	}
	got, isDir, err := ReadNoReparse(real, sha)
	if err != nil || isDir || !got.Equal(want) {
		t.Fatalf("a plain file: digest %v, dir %v, err %v; want %v", got, isDir, err, want)
	}
	for name, p := range map[string]string{"a directory": realDir, "the volume root": filepath.VolumeName(dir) + `\`} {
		if ds, isDir, err := ReadNoReparse(p, sha); err != nil || !isDir || ds != nil {
			t.Errorf("%s: digest %v, dir %v, err %v; want a directory and no digest", name, ds, isDir, err)
		}
	}
	if mask, err := windows.GetLogicalDrives(); err == nil {
		for i := 25; i >= 3; i-- {
			if mask&(1<<uint(i)) == 0 {
				root := string(rune('A'+i)) + `:\`
				if _, isDir, err := ReadNoReparse(root, sha); err == nil || isDir {
					t.Errorf("the unused drive root %s: dir %v, err %v; want an error", root, isDir, err)
				}
				break
			}
		}
	}
	if wf, err := os.OpenFile(real, os.O_WRONLY, 0); err != nil {
		t.Fatalf("open a writer: %v", err)
	} else {
		if ds, _, err := ReadNoReparse(real, sha); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) || ds != nil {
			t.Errorf("a file open for writing: digest %v, err %v; want a sharing violation and no digest", ds, err)
		}
		_ = wf.Close()
	}
	junc := filepath.Join(dir, "junc")
	link := filepath.Join(dir, "link.txt")
	mklink(t, "/J", junc, realDir)
	mklink(t, link, real)
	for name, p := range map[string]string{"symlink to a local file": link, "junction mid-path": filepath.Join(junc, "in.txt"), "junction as leaf": junc} {
		if ds, _, err := ReadNoReparse(p, sha); !errors.Is(err, ErrReparsePoint) || ds != nil {
			t.Errorf("%s: digest %v, err %v; want ErrReparsePoint and no digest", name, ds, err)
		}
	}
	if _, _, err := ReadNoReparse(`\\server\share\in.txt`, sha); err == nil {
		t.Errorf("a UNC path was not refused")
	}
}

// A launch walks the command's path without following anything: a plain file is
// fine, and a symlink as the file, a junction mid-path, a directory, a missing
// file and a path on a share are all refused (the reparse ones as ErrReparsePoint).
func TestRealHostCheckLaunchPath(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "realdir")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(realDir, "tool.exe")
	if err := os.WriteFile(plain, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	junc := filepath.Join(dir, "junc")
	link := filepath.Join(dir, "link.exe")
	mklink(t, "/J", junc, realDir)
	mklink(t, link, plain)
	if err := CheckLaunchPath(plain); err != nil {
		t.Errorf("a plain local file: %v", err)
	}
	for name, p := range map[string]string{"symlink as the file": link, "junction mid-path": filepath.Join(junc, "tool.exe")} {
		if err := CheckLaunchPath(p); !errors.Is(err, ErrReparsePoint) {
			t.Errorf("%s: err = %v, want ErrReparsePoint", name, err)
		}
	}
	for name, p := range map[string]string{"directory": realDir, "missing": filepath.Join(realDir, "no.exe"),
		"UNC": `\\server\share\tool.exe`, "relative": `tool.exe`} {
		if err := CheckLaunchPath(p); err == nil {
			t.Errorf("%s: not refused", name)
		}
	}
}

// The review case: "x.exe." and "x.exe" both exist, and the launch's name for the
// first is Win32's for the second. The walk would have checked the first, in the
// extended-length namespace, and Windows run the second. Every spelling Win32
// reads as another file is refused, and the files it reads as themselves are not.
func TestRealHostCheckLaunchPathRefusesAPathWin32ReadsAsAnother(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string) {
		t.Helper()
		f, err := os.Create(`\\?\` + dir + `\` + name)
		if err != nil {
			t.Fatalf("create %q: %v", name, err)
		}
		f.Close()
	}
	t.Cleanup(func() { os.Remove(`\\?\` + dir + `\x.exe.`) })
	mk("x.exe.")
	mk("x.exe")
	mk("plain.exe")
	for _, name := range []string{`x.exe.`, `x.exe `, `plain.exe:evil`, `con`, `nul.exe`, `COM1`, `lpt9.txt`, `.\x.exe`, `sub\..\plain.exe`, `plain.exe\.`} {
		if err := CheckLaunchPath(dir + `\` + name); !errors.Is(err, ErrPathInterpretation) {
			t.Errorf("%q: %v, want ErrPathInterpretation", name, err)
		}
	}
	if err := CheckLaunchPath(dir + `\x.exe`); err != nil {
		t.Errorf("x.exe: %v", err)
	}
	if err := CheckLaunchPath(dir + `\plain.exe`); err != nil {
		t.Errorf("plain.exe: %v", err)
	}
	if err := CheckLaunchDir(dir + `\.`); !errors.Is(err, ErrPathInterpretation) {
		t.Errorf("a working directory ending in '.': %v", err)
	}
	if err := CheckLaunchDir(dir + ` `); !errors.Is(err, ErrPathInterpretation) {
		t.Errorf("a working directory ending in ' ': %v", err)
	}
	if err := CheckLaunchDir(dir); err != nil {
		t.Errorf("the plain directory: %v", err)
	}
	if err := win32Interpretation(dir + `\x.exe.`); !errors.Is(err, ErrPathInterpretation) {
		t.Errorf("GetFullPathName alone does not see x.exe. as another path: %v", err)
	}
}

func TestRealHostComparePathsIgnoresCaseAndThePrefixOnly(t *testing.T) {
	if err := comparePaths(`C:\Dir\X.exe`, `c:\dir\x.EXE`); err != nil {
		t.Error(err)
	}
	if err := comparePaths(`\\?\C:\d\x.exe`, `C:\d\x.exe`); err != nil {
		t.Error(err)
	}
	if err := comparePaths(`C:\d\x.exe.`, `C:\d\x.exe`); !errors.Is(err, ErrPathInterpretation) {
		t.Errorf("%v", err)
	}
}
