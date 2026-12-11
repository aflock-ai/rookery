// jade:ring local
package commandrun

import (
	"slices"
	"testing"
)

// Two runs in one process, or an untraced run's empty list, must not erase another run's protected
// key paths while it runs; a path is released when its last run ends, so a retired key no longer
// blocks a later run (review rounds 45 and 46).
func TestProtectFromBuildIsHeldByEachRunUntilItEnds(t *testing.T) {
	protectedMu.Lock()
	saved := protectedFromBuild
	protectedFromBuild = map[string]int{}
	protectedMu.Unlock()
	t.Cleanup(func() { protectedMu.Lock(); protectedFromBuild = saved; protectedMu.Unlock() })

	relA := ProtectFromBuild([]string{`C:\keys\a.pem`})
	relNone := ProtectFromBuild(nil)
	relB := ProtectFromBuild([]string{`C:\keys\a.pem`, `C:\keys\b.pem`, ""})
	if got := protectedPaths(); !slices.Equal(got, []string{`C:\keys\a.pem`, `C:\keys\b.pem`}) {
		t.Errorf("protected paths with three runs = %q, want both keys", got)
	}
	relNone()
	relA()
	relA() // idempotent
	if got := protectedPaths(); !slices.Equal(got, []string{`C:\keys\a.pem`, `C:\keys\b.pem`}) {
		t.Errorf("a.pem is still held by the second run: %q", got)
	}
	relB()
	if got := protectedPaths(); len(got) != 0 {
		t.Errorf("every run ended, yet %q is still protected", got)
	}
}
