// jade:ring local
package commandrun

import (
	"strings"
	"testing"
)

// A SYSTEM caller's build whose working directory is usable only through a group grant is refused
// before launch unless the operator asserted one trust domain on the host; the refusal names the
// variable, the gap and the undo (review round 40, C1).
func TestETWSharedWorkdirIsRefusedUnlessAsserted(t *testing.T) {
	for _, env := range []string{"", "0", "true", "yes"} {
		r := etwSharedWorkdirRefusal(`C:\work`, env)
		if r == "" {
			t.Errorf("env %q was accepted", env)
			continue
		}
		for _, want := range []string{sharedWorkdirEnv, WindowsGapWorkdirSharedWithOtherBuilds, "Undo", "25530"} {
			if !strings.Contains(r, want) {
				t.Errorf("env %q: the refusal does not mention %q: %s", env, want, r)
			}
		}
	}
	if r := etwSharedWorkdirRefusal(`C:\work`, "1"); r != "" {
		t.Errorf("an asserted host was refused: %s", r)
	}
}
