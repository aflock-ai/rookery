// jade:ring local
package commandrun

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// cilock starts in C:\Program Files\Tools and PATH names the same directory by its 8.3 spelling. The
// two probes find one executable, so the PATH hit clears the current-directory hit and the command
// runs, as os/exec runs it; comparing the two spellings as strings refused it with ErrDot. Two
// different files are still the ErrDot (review round 42).
func TestEtwResolveSameFileUnderTwoSpellingsIsNotErrDot(t *testing.T) {
	f := newFakeFS()
	f.add(`C:\Program Files\Tools`, `tool.exe`)
	f.add(`C:\PROGRA~1\Tools`, `tool.exe`)
	r := etwResolver{PathEnv: `C:\PROGRA~1\Tools`, PathExt: ".EXE", Dir: `C:\work`, Cwd: `C:\Program Files\Tools`, Probe: f.probe}
	if got, err := r.Resolve("tool"); !errors.Is(err, exec.ErrDot) {
		t.Fatalf("without file identities the two spellings are two files: %q, %v, want ErrDot", got, err)
	}
	same := func(string) func(string) (string, error) {
		return func(p string) (string, error) {
			if l := strings.ToLower(p); strings.Contains(l, `program files\tools`) || strings.Contains(l, `progra~1\tools`) {
				return "vol1:file5", nil
			}
			return "", errors.New("not a file")
		}
	}
	r.Identity = same("")
	if got, err := r.Resolve("tool"); err != nil || !strings.EqualFold(got, `C:\PROGRA~1\Tools\tool.exe`) {
		t.Errorf("the same file by two spellings: %q, %v, want the PATH entry's file with no ErrDot", got, err)
	}
	r.Identity = func(p string) (string, error) {
		if strings.Contains(strings.ToLower(p), `progra~1`) {
			return "vol1:file6", nil
		}
		return "vol1:file5", nil
	}
	if got, err := r.Resolve("tool"); !errors.Is(err, exec.ErrDot) {
		t.Errorf("two different files: %q, %v, want ErrDot", got, err)
	}
}
