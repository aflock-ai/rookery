// jade:ring nightly
//go:build windows

package etw

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// mklink makes a link with cmd's mklink (a symlink needs Administrators or developer mode; the
// hosted Windows legs run as an administrator).
func mklink(t *testing.T, args ...string) {
	t.Helper()
	cmd := exec.Command(os.Getenv("ComSpec"), append([]string{"/c", "mklink"}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mklink %v: %v: %s", args, err, out)
	}
}

// TestRealHostWalkFollowsNoLink holds walkOpen's refusals through its two exported callers: a
// plain file opens; a link of every kind, at the leaf or above it, is refused as ErrReparsePoint
// and never reached, whichever kind the caller asked for; a share is refused before anything is
// opened; a directory, the volume root and a path through a file are not files. Every refusal is checked by its sentinel, so a refusal for another
// reason (the file missing, access denied) fails the test.
func TestRealHostWalkFollowsNoLink(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "realdir", "sub")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(realDir, "f.txt")
	if err := os.WriteFile(file, []byte("alpha"), 0o600); err != nil {
		t.Fatal(err)
	}
	junc := filepath.Join(dir, "junc")
	dlink := filepath.Join(dir, "dlink")
	flink := filepath.Join(dir, "flink.txt")
	mklink(t, "/J", junc, filepath.Join(dir, "realdir"))
	mklink(t, "/D", dlink, realDir)
	mklink(t, flink, file)

	f, err := OpenFileNoReparse(file)
	if err != nil {
		t.Fatalf("a plain file: %v", err)
	}
	got, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(got) != "alpha" {
		t.Fatalf("a plain file read %q, %v; want alpha", got, err)
	}

	links := map[string]string{
		"file symlink at the leaf":   flink,
		"directory symlink mid-path": filepath.Join(dlink, "f.txt"),
		"junction mid-path":          filepath.Join(junc, "sub", "f.txt"),
		"directory symlink as leaf":  dlink,
		"junction as leaf":           junc,
	}
	for name, p := range links {
		if f, err := OpenFileNoReparse(p); !errors.Is(err, ErrReparsePoint) {
			if f != nil {
				_ = f.Close()
			}
			t.Errorf("OpenFileNoReparse, %s: err = %v, want ErrReparsePoint", name, err)
		}
		if _, err := FileIdentity(p); !errors.Is(err, ErrReparsePoint) {
			t.Errorf("FileIdentity, %s: err = %v, want ErrReparsePoint", name, err)
		}
	}

	for name, p := range map[string]string{"UNC": `\\server\share\f.txt`, "extended UNC": `\\?\UNC\server\share\f.txt`} {
		if _, err := OpenFileNoReparse(p); !errors.Is(err, ErrNetworkPath) {
			t.Errorf("OpenFileNoReparse, %s: err = %v, want ErrNetworkPath", name, err)
		}
		if _, err := FileIdentity(p); !errors.Is(err, ErrNetworkPath) {
			t.Errorf("FileIdentity, %s: err = %v, want ErrNetworkPath", name, err)
		}
	}

	volumeRoot := filepath.VolumeName(dir) + `\`
	for name, p := range map[string]string{"a directory": realDir, "the volume root": volumeRoot} {
		if f, err := OpenFileNoReparse(p); !errors.Is(err, ErrNotAFile) {
			if f != nil {
				_ = f.Close()
			}
			t.Errorf("OpenFileNoReparse, %s: err = %v, want ErrNotAFile", name, err)
		}
		if _, err := FileIdentity(p); !errors.Is(err, ErrNotAFile) {
			t.Errorf("FileIdentity, %s: err = %v, want ErrNotAFile", name, err)
		}
	}
	if _, err := FileIdentity(filepath.Join(file, "below-a-file")); !errors.Is(err, ErrNotAFile) {
		t.Errorf("FileIdentity of a path through a file: err = %v, want ErrNotAFile", err)
	}
	// A drive letter with no volume behind it is one Windows cannot classify: refused, not opened.
	if mask, err := windows.GetLogicalDrives(); err == nil {
		for i := 25; i >= 3; i-- {
			if mask&(1<<uint(i)) == 0 {
				p := string(rune('A'+i)) + `:\f.txt`
				if _, err := FileIdentity(p); !errors.Is(err, ErrUnsupportedPath) {
					t.Errorf("FileIdentity on the unused drive %s: err = %v, want ErrUnsupportedPath", p, err)
				}
				break
			}
		}
	}
	if _, err := FileIdentity("relative.txt"); !errors.Is(err, ErrUnsupportedPath) {
		t.Errorf("FileIdentity of a relative path: err = %v, want ErrUnsupportedPath", err)
	}
}

// TestRealHostOpenFileNoReparseAdmitsReadersOnly holds the share mode OpenFileNoReparse opens with:
// while it is held no writer can open the file, so a hash read through it cannot be torn; another
// reader can.
func TestRealHostOpenFileNoReparseAdmitsReadersOnly(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f.txt")
	if err := os.WriteFile(file, []byte("alpha"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenFileNoReparse(file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if w, err := os.OpenFile(file, os.O_WRONLY, 0); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		if w != nil {
			_ = w.Close()
		}
		t.Errorf("a writer while held: err = %v, want a sharing violation", err)
	}
	r, err := os.Open(file)
	if err != nil {
		t.Fatalf("a second reader while held: %v", err)
	}
	_ = r.Close()
}

// TestRealHostFileIdentityNamesTheFileNotTheSpelling holds that two spellings of one file, its long
// name and its 8.3 alias, get one identity and another file gets another.
func TestRealHostFileIdentityNamesTheFileNotTheSpelling(t *testing.T) {
	dir := t.TempDir()
	long := filepath.Join(dir, "a-long-file-name.txt")
	other := filepath.Join(dir, "other.txt")
	for _, p := range []string{long, other} {
		if err := os.WriteFile(p, []byte(p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	idLong, err := FileIdentity(long)
	if err != nil {
		t.Fatal(err)
	}
	idOther, err := FileIdentity(other)
	if err != nil {
		t.Fatal(err)
	}
	if idLong == idOther {
		t.Fatalf("two files share the identity %s", idLong)
	}
	lp, err := windows.UTF16PtrFromString(long)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, 1024)
	n, err := windows.GetShortPathName(lp, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		t.Fatalf("GetShortPathName: %v", err)
	}
	short := windows.UTF16ToString(buf[:n])
	if short == long {
		t.Skipf("the volume makes no 8.3 names (%s)", short)
	}
	idShort, err := FileIdentity(short)
	if err != nil {
		t.Fatalf("FileIdentity(%s): %v", short, err)
	}
	if idShort != idLong {
		t.Errorf("FileIdentity(%s) = %s, FileIdentity(%s) = %s; want one identity", short, idShort, long, idLong)
	}
}
