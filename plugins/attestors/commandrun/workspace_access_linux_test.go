// jade:ring local
//go:build linux

package commandrun

import (
	"os"
	"path/filepath"
	"testing"
)

// The e2e helper that loosens ownership and modes for the tracee must only ever
// touch a test's own temp tree. Called with a system binary such as /bin/sh it
// once walked /bin, and on a merged-/usr host (/bin -> usr/bin) chown/chmod
// follow the link: /usr/bin would end up owned by SUDO_UID and mode 0666.
func TestWorkspaceToLoosen_OnlyInsideTheTempDir(t *testing.T) {
	tmp := t.TempDir()
	if dir, ok := workspaceToLoosen(filepath.Join(tmp, "bin", "tool")); !ok || dir != filepath.Join(tmp, "bin") {
		t.Fatalf("temp-dir binary: got %q %v, want its dir", dir, ok)
	}
	for _, p := range []string{"/bin/sh", "/usr/bin/env", "/tool", "relative/tool", filepath.Join(os.TempDir(), "..", "etc", "x")} {
		if dir, ok := workspaceToLoosen(p); ok {
			t.Errorf("%s: would loosen %q; only paths inside the temp dir may be touched", p, dir)
		}
	}
	if _, ok := workspaceToLoosen(os.TempDir() + "/x"); ok {
		t.Error("the temp dir itself must not be loosened, only a test's subtree in it")
	}
}
