// jade:ring local

package sbom

// formal:differential attestor-evidence TestContainerDigestMatchesTheModel

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// formal/attestor-evidence/vectors/attestor-evidence.json is generated from the Lean model
// (AttestorEvidence/VectorsJson.lean) and its build fails when the file is stale. The "sbom" rows are the model's
// containerDigest: a container component's version names an image only when it is exactly sha256:<64 lowercase hex>.
// Each row is replayed through containerDigestFromVersion and must give the model's digest, or "" where the model
// abstains. The model's other slices are replayed by plugins/attestors/commandrun.
func TestContainerDigestMatchesTheModel(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "..", "formal", "attestor-evidence", "vectors", "attestor-evidence.json")) //nolint:gosec // the committed model vectors
	if err != nil {
		if os.Getenv("JADE_FORMAL_DIFFERENTIAL") == "1" {
			t.Fatalf("formal:differential: vectors not on disk (%v)", err)
		}
		t.Skipf("formal:differential: vectors not on disk (%v)", err)
	}
	defer func() { _ = f.Close() }()
	var rows, nulls int
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var r struct {
			Slice string
			In    json.RawMessage
			Out   json.RawMessage
		}
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if r.Slice != "sbom" {
			continue
		}
		rows++
		var in []string
		var out *string
		if err := json.Unmarshal(r.In, &in); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(r.Out, &out); err != nil {
			t.Fatal(err)
		}
		want := ""
		if out != nil {
			want = *out
		} else {
			nulls++
		}
		if got := containerDigestFromVersion(in[0], in[1]); got != want {
			t.Errorf("containerDigestFromVersion(%q, %q) = %q, model %q", in[0], in[1], got, want)
		}
	}
	if rows < 8 || nulls == 0 || nulls == rows {
		t.Fatalf("%d sbom rows, %d abstentions: the table must hold both answers", rows, nulls)
	}
}
