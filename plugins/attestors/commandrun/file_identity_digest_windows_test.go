// jade:ring local
//go:build windows

package commandrun

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// linkTo makes a file symlink (or, failing that, a hard-link-free fallback via mklink) at link to
// target; false when the process cannot make one.
func linkTo(link, target string) bool {
	if os.Symlink(target, link) == nil {
		return true
	}
	return exec.Command(os.Getenv("ComSpec"), "/c", "mklink", link, target).Run() == nil
}

// A privileged process (SYSTEM or elevated) takes the program's digest through the volume-root
// walk, so it follows no link: a file symlink and a file under a directory symlink are both
// refused (ELOOP), and a plain path opens. An unprivileged process opens as it always did and
// follows a link (a user's own shell would), while openForHashingNoFollow still refuses the final
// link. Round 35 C1.
func TestProgramDigestOpenFollowsNoLinkWhenPrivileged(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	prog := filepath.Join(real, "prog.exe")
	if err := os.WriteFile(prog, []byte("AAAA"), 0o644); err != nil {
		t.Fatal(err)
	}
	fileLink := filepath.Join(dir, "prog-link.exe")
	dirLink := filepath.Join(dir, "dirlink")
	if !linkTo(fileLink, prog) || !linkTo(dirLink, real) {
		t.Skip("this process cannot create symlinks")
	}
	was := privilegedProcess
	t.Cleanup(func() { privilegedProcess = was })

	privilegedProcess = func() bool { return true }
	for name, p := range map[string]string{"file symlink": fileLink, "file under a directory symlink": filepath.Join(dirLink, "prog.exe")} {
		for fn, open := range map[string]func(string) (*os.File, error){"openForHashing": openForHashing, "openForHashingNoFollow": openForHashingNoFollow} {
			f, err := open(p)
			if err == nil {
				f.Close()
				t.Errorf("privileged %s followed %s", fn, name)
			} else if !errors.Is(err, syscall.ELOOP) {
				t.Errorf("privileged %s on %s: %v, want ELOOP", fn, name, err)
			}
		}
	}
	f, err := openForHashing(prog)
	if err != nil {
		t.Fatalf("privileged open of a plain path: %v", err)
	}
	f.Close()

	privilegedProcess = func() bool { return false }
	f, err = openForHashing(fileLink)
	if err != nil {
		t.Fatalf("unprivileged open through a link: %v", err)
	}
	f.Close()
	if f, err := openForHashingNoFollow(fileLink); err == nil {
		f.Close()
		t.Error("unprivileged openForHashingNoFollow followed a final link")
	}
}
