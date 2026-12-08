// jade:ring local

package seededrules

import (
	"strings"
	"testing"
)

func TestCommandPinWritesTheArgvAndRefusesEmptyOnes(t *testing.T) {
	m, err := CommandPin([]string{"go", "test", "./..."})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m, `expected := ["go","test","./..."]`) || strings.Contains(m, argvSlot) {
		t.Errorf("module does not carry the argv: %s", m)
	}
	for name, argv := range map[string][]string{"nil": nil, "empty": {}, "blank executable": {" ", "test"}, "empty executable": {"", "x"}} {
		if _, err := CommandPin(argv); err == nil {
			t.Errorf("%s: an argv that names no executable must be refused", name)
		}
	}
	// Later words are data, empty and spaced ones included.
	m, err = CommandPin([]string{"printf", "%s", "", " "})
	if err != nil {
		t.Fatalf("empty and spaced arguments after the executable are valid: %v", err)
	}
	if !strings.Contains(m, `expected := ["printf","%s",""," "]`) {
		t.Errorf("the empty argument was not pinned: %s", m)
	}
}

// An argv word is data in the module, never Rego: quotes and newlines stay inside the JSON string.
func TestCommandPinKeepsHostileWordsInsideTheLiteral(t *testing.T) {
	m, err := CommandPin([]string{"sh", "-c", "x\"]\ndeny[msg] { true }\n#"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(m, "\ndeny[msg] {") != 2 {
		t.Errorf("a word reached the Rego as code:\n%s", m)
	}
}
