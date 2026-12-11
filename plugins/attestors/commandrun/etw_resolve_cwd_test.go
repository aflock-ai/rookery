// jade:ring local
package commandrun

import (
	"strings"
	"testing"
)

// A copy of the tool in the working directory (a checkout) is not a hit for a bare name: os/exec
// looks from the directory cilock started in, before the working directory is assigned, and finds
// the PATH entry. The traced run resolves the same file instead of refusing with ErrDot (review
// round 39, C3). An explicit relative path still starts from the working directory.
func TestEtwResolveBareNameIgnoresACopyInTheWorkingDirectory(t *testing.T) {
	f := newFakeFS()
	f.add(`c:\checkout`, `tool.exe`)
	f.add(`c:\tools`, `tool.exe`)
	r := etwResolver{PathEnv: `c:\tools`, PathExt: ".EXE", Dir: `c:\checkout`, Cwd: `c:\launcher`, Probe: f.probe}
	if got, err := r.Resolve("tool"); err != nil || !strings.EqualFold(got, `c:\tools\tool.exe`) {
		t.Errorf("%q, %v, want c:\\tools\\tool.exe", got, err)
	}
	if got, err := r.Resolve(`.\tool`); err != nil || !strings.EqualFold(got, `c:\checkout\tool.exe`) {
		t.Errorf("explicit relative path: %q, %v, want c:\\checkout\\tool.exe", got, err)
	}
}
