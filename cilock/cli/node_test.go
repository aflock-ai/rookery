// jade:ring local

package cli

import (
	"strings"
	"testing"
)

func TestNodeCommandsAreRegistered(t *testing.T) {
	for _, path := range [][]string{{"node", "enroll"}, {"node", "status"}} {
		c, _, err := New().Find(path)
		if err != nil || c.Name() != path[1] {
			t.Errorf("cilock %s not registered: %v", strings.Join(path, " "), err)
		}
	}
	// The experimental launcher commands join the same group, never a second `node`.
	t.Setenv("CILOCK_EXPERIMENTAL_NODE", "1")
	var nodes int
	for _, c := range New().Commands() {
		if c.Name() == "node" {
			nodes++
		}
	}
	if nodes != 1 {
		t.Fatalf("%d `node` commands registered, want 1", nodes)
	}
}
