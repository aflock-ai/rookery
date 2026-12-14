// jade:ring nightly
//go:build windows

package etw

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A working directory is walked the way a command is: a plain directory is fine;
// a directory symlink, a junction mid-path, a file, a missing directory, a share and
// a relative path are refused (the links as ErrReparsePoint).
func TestRealHostCheckLaunchDir(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "realdir", "sub")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(realDir, "f.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	junc := filepath.Join(dir, "junc")
	dlink := filepath.Join(dir, "dlink")
	mklink(t, "/J", junc, filepath.Join(dir, "realdir"))
	mklink(t, "/D", dlink, realDir)
	if err := CheckLaunchDir(realDir); err != nil {
		t.Errorf("a plain directory: %v", err)
	}
	// The volume root is the leaf of its own walk, opened with the leaf's access and share mode.
	if err := CheckLaunchDir(filepath.VolumeName(dir) + `\`); err != nil {
		t.Errorf("the volume root: %v", err)
	}
	for name, p := range map[string]string{"directory symlink": dlink, "junction mid-path": filepath.Join(junc, "sub")} {
		if err := CheckLaunchDir(p); !errors.Is(err, ErrReparsePoint) {
			t.Errorf("%s: err = %v, want ErrReparsePoint", name, err)
		}
	}
	for name, p := range map[string]string{"a file": file, "missing": filepath.Join(realDir, "no"), "UNC": `\\server\share\dir`, "relative": `dir`} {
		if err := CheckLaunchDir(p); err == nil {
			t.Errorf("%s: not refused", name)
		}
	}
}
