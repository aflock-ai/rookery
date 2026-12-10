//go:build linux

// jade:ring local

package commandrun

// formal:differential attestor-evidence TestFileCapabilityMatchesTheModel

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// The "setid" rows of formal/attestor-evidence/vectors/attestor-evidence.json are the model's setIdOf: (modeSetId,
// hasFd, attribute answer). The part fileCapabilityOf decides is the attribute answer for a program that was opened
// (hasFd) and has no set-id mode bit: present is true, an absent attribute (ENODATA) or a file system that cannot
// carry one (EOPNOTSUPP) is false, and every other error leaves it unknown, never false. Those rows are replayed with
// the descriptor read stubbed to give each answer. The rows the model answers from the mode bit or from no descriptor
// are programFileFacts' and are counted, not replayed here.
func TestFileCapabilityMatchesTheModel(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "..", "formal", "attestor-evidence", "vectors", "attestor-evidence.json")) //nolint:gosec // the committed model vectors
	if err != nil {
		if os.Getenv("JADE_FORMAL_DIFFERENTIAL") == "1" {
			t.Fatalf("formal:differential: vectors not on disk (%v)", err)
		}
		t.Skipf("formal:differential: vectors not on disk (%v)", err)
	}
	defer func() { _ = f.Close() }()

	file, err := os.CreateTemp(t.TempDir(), "prog")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()

	answers := map[string]error{"present": nil, "enodata": unix.ENODATA, "eopnotsupp": unix.EOPNOTSUPP, "error": unix.EIO}
	oldF, oldG := fgetxattr, getxattr
	t.Cleanup(func() { fgetxattr, getxattr = oldF, oldG })

	var replayed, skipped int
	seen := map[string]bool{}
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
		if r.Slice != "setid" {
			continue
		}
		var mode, hasFd bool
		var x string
		_ = json.Unmarshal(r.In[0], &mode)
		_ = json.Unmarshal(r.In[1], &hasFd)
		_ = json.Unmarshal(r.In[2], &x)
		if mode || !hasFd {
			skipped++
			continue
		}
		var want *bool
		if err := json.Unmarshal(r.Out, &want); err != nil {
			t.Fatal(err)
		}
		xerr, known := answers[x]
		if !known {
			t.Fatalf("unknown attribute answer %q", x)
		}
		fgetxattr = func(int, string, []byte) (int, error) { return 0, xerr }
		getxattr = func(string, string, []byte) (int, error) { return 0, errors.New("the path form must not be asked") }
		got, why := fileCapabilityOf(file)
		replayed++
		seen[x] = true
		switch {
		case want == nil && got != nil:
			t.Errorf("attribute %s: set-id %v, model unknown", x, *got)
		case want != nil && (got == nil || *got != *want):
			t.Errorf("attribute %s: set-id %v (%q), model %v", x, got, why, *want)
		case want == nil && why == "":
			t.Errorf("attribute %s: unknown without a reason", x)
		}
	}
	if replayed < 3 || len(seen) != 4 {
		t.Fatalf("replayed %d rows over %d attribute answers (%d left to programFileFacts); the table must hold all four", replayed, len(seen), skipped)
	}
}
