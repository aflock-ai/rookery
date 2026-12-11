// jade:ring local
package commandrun

import (
	"strings"
	"testing"
)

// Windows clamps ".." at the drive root: C:\src\..\..\SDK\bin is C:\SDK\bin. A PATH entry the join
// could not normalize was skipped as if the directory did not exist, and a compiler in a later entry
// ran instead (review round 43).
func TestEtwResolveDotDotPastTheRootIsClampedLikeWindows(t *testing.T) {
	f := newFakeFS()
	f.add(`c:\SDK\bin`, `cl.exe`)
	f.add(`c:\legacy\bin`, `cl.exe`)
	r := etwResolver{PathEnv: `C:\src\..\..\SDK\bin;C:\legacy\bin`, PathExt: ".EXE", Dir: `c:\work`, Cwd: `c:\launcher`, Probe: f.probe}
	if got, err := r.Resolve("cl"); err != nil || !strings.EqualFold(got, `c:\SDK\bin\cl.exe`) {
		t.Errorf("%q, %v, want c:\\SDK\\bin\\cl.exe", got, err)
	}
}
