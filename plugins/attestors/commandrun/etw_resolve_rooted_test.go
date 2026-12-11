// jade:ring local

package commandrun

import (
	"errors"
	"io/fs"
	"os/exec"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/etw"
)

// With the working directory in the extended form (\\?\C:\work) a PATH entry that is just a root (\tools)
// cannot be made absolute: it was not looked at, so a compiler in a later entry is not known to be the one
// that would have run, and the lookup refuses (review round 12 of the core).
func TestEtwResolveARootRelativePathEntryItCannotMakeAbsoluteIsUnsearchable(t *testing.T) {
	probe := func(p string) error {
		switch p {
		case `C:\tools\cl.exe`, `C:\srvdir\cl.exe`:
			return nil
		}
		return fs.ErrNotExist
	}
	r := etwResolver{PathEnv: `\tools;C:\srvdir`, PathExt: ".EXE", Dir: `C:\work`, Cwd: `\\?\C:\work`, NoDefaultCwd: true, Probe: probe}
	got, err := r.Resolve("cl")
	if err == nil {
		t.Fatalf("resolved to %q although the first PATH entry could not be looked at", got)
	}
	if !errors.Is(err, etw.ErrUnsearchable) {
		t.Errorf("refused with %v, want ErrUnsearchable", err)
	}
	// from an ordinary working directory the entry is searched: its hit is found, and as os/exec has it for an
	// entry relative to the current drive, it is the ErrDot hit, never a later entry's file
	r.Cwd = `C:\work`
	got, err = r.Resolve("cl")
	if got != `C:\tools\cl.exe` || !errors.Is(err, exec.ErrDot) {
		t.Errorf("from C:\\work: %q, %v, want C:\\tools\\cl.exe with ErrDot", got, err)
	}
}
