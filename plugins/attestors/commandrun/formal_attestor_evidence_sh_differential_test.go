// jade:ring local

package commandrun

// formal:differential attestor-evidence TestShCommandWordsMatchesTheModel

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// formal/attestor-evidence/vectors/attestor-evidence.json is generated from the Lean model
// (AttestorEvidence/VectorsJson.lean) and its build fails when the file is stale. The "sh-c-words" rows are the
// model's shWords: argv [sh, -c, text] names its command words only when the text has no shell syntax, no shell
// function is in the environment and no leading assignment. Each row is replayed through shCommandWords.
func TestShCommandWordsMatchesTheModel(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "..", "formal", "attestor-evidence", "vectors", "attestor-evidence.json")) //nolint:gosec // the committed model vectors
	if err != nil {
		if os.Getenv("JADE_FORMAL_DIFFERENTIAL") == "1" {
			t.Fatalf("formal:differential: vectors not on disk (%v)", err)
		}
		t.Skipf("formal:differential: vectors not on disk (%v)", err)
	}
	defer func() { _ = f.Close() }()
	var rows, abstain int
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var r struct {
			Slice string
			In    []json.RawMessage
			Out   json.RawMessage
		}
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if r.Slice != "sh-c-words" {
			continue
		}
		var argv []string
		var fns bool
		if err := json.Unmarshal(r.In[0], &argv); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(r.In[1], &fns); err != nil {
			t.Fatal(err)
		}
		var environ []string
		if fns {
			environ = []string{"BASH_FUNC_f%%=() { :; }"}
		}
		rows++
		var out []string
		if err := json.Unmarshal(r.Out, &out); err != nil {
			t.Fatal(err)
		}
		got, ok := shCommandWords(argv, environ)
		if out == nil {
			abstain++
			if ok {
				t.Errorf("shCommandWords(%q, fns=%v) = %q, model abstains", argv, fns, got)
			}
			continue
		}
		if !ok || !slices.Equal(got, out) {
			t.Errorf("shCommandWords(%q, fns=%v) = %q (%v), model %q", argv, fns, got, ok, out)
		}
	}
	if rows < 10 || abstain == 0 || abstain == rows {
		t.Fatalf("%d sh-c rows, %d abstentions: the table must hold both answers", rows, abstain)
	}
}
