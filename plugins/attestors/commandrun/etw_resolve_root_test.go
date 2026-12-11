// jade:ring local
package commandrun

import (
	"errors"
	"os/exec"
	"testing"
)

// A PATH entry that is just a backslash names the current drive's root. A compiler there is an
// ErrDot hit, as os/exec has it (the path is not absolute), and a compiler in a later entry is not
// chosen over it; before, the entry was read as an empty directory and the launcher's own directory
// was probed instead (review round 41).
func TestEtwResolveRootSeparatorPathEntryIsTheDriveRoot(t *testing.T) {
	f := newFakeFS()
	f.add(`c:`, `cl.exe`)
	f.add(`c:\tools`, `cl.exe`)
	r := etwResolver{PathEnv: `\;c:\tools`, PathExt: ".EXE", Dir: `c:\work`, Cwd: `c:\launcher`, Probe: f.probe}
	if got, err := r.Resolve("cl"); !errors.Is(err, exec.ErrDot) {
		t.Errorf("%q, %v, want ErrDot for the compiler at the drive root", got, err)
	}
}
