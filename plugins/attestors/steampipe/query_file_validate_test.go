// jade:ring nightly

// query_file_validate_test.go runs the query-file mode against the real
// steampipe binary on PATH (no plugin or cloud account is needed: the queries
// select constants). The hermetic tests use a test double that resolves its
// argument the way steampipe was seen to; this one holds the double to the
// real tool.
//
//	go test -tags validate -run TestValidateQueryFile \
//	    github.com/aflock-ai/rookery/plugins/attestors/steampipe

//go:build validate

package steampipe

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/producttest"
)

func TestValidateQueryFile_RealSteampipe(t *testing.T) {
	if _, err := exec.LookPath("steampipe"); err != nil {
		t.Fatalf("this validation needs the real steampipe on PATH: %v", err)
	}
	second := "select 42 as from_second_file\n"
	for name, tc := range map[string]struct {
		text      func(dir string) string
		wantRows  string // a substring of the rows; "" means the attestation must fail
		wantCount int
	}{
		"sql with a leading comment": {func(string) string { return "-- stores\nwith s as (select 7 as n)\nselect n from s\n" }, `"n": 7`, 1},
		// SQL may end in a comment that ends in ".sql"; steampipe refuses a bare
		// argument of that shape as a missing file.
		"sql that ends in .sql": {func(string) string { return "select 7 as n -- see stores.sql" }, `"n": 7`, 1},
		// The scan retirement rests on: a query that ran and matched nothing is
		// one bound result with no rows, never a failure and never unsigned.
		"sql that matches no row":    {func(string) string { return "select 1 as n where false" }, `"rows": []`, 0},
		"sql with markup in a value": {func(string) string { return "select 7 as n, 'R&D <b>' as team" }, `"team": "R&D <b>"`, 1},
		"a relative .sql path":       {func(string) string { return "pack/check.sql" }, "", 0},
		"an absolute .sql path":      {func(dir string) string { return filepath.Join(dir, "pack", "check.sql") }, "", 0},
		"a relative path, newline":   {func(string) string { return "pack/check.sql\n" }, "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := producttest.Context(t, "application/json", nil)
			dir := ctx.WorkingDir()
			if err := os.MkdirAll(filepath.Join(dir, "pack"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "pack", "check.sql"), []byte(second), 0o600); err != nil {
				t.Fatal(err)
			}
			text := tc.text(dir)
			if err := os.WriteFile(filepath.Join(dir, "stores.sql"), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			a := New()
			WithQueryFile("stores.sql")(a)
			err := a.Attest(ctx)
			for _, r := range a.Predicate.Results {
				if strings.Contains(string(r.Rows), "from_second_file") {
					t.Fatalf("steampipe ran the second file under digest %s", r.QueryDigest)
				}
			}
			if tc.wantRows == "" {
				if err == nil {
					t.Fatalf("a query that is only a path attested: %s", a.Predicate.Results[0].Rows)
				}
				return
			}
			if err != nil {
				t.Fatalf("Attest: %v", err)
			}
			sum := sha256.Sum256([]byte(text))
			r := a.Predicate.Results[0]
			if r.QueryDigest != hex.EncodeToString(sum[:]) || !strings.Contains(string(r.Rows), tc.wantRows) {
				t.Fatalf("digest %s rows %s", r.QueryDigest, r.Rows)
			}
			if len(r.ResultHash) != 64 || r.RowCount != tc.wantCount {
				t.Fatalf("resultHash %q rowCount %d, want a SHA-256 and %d row(s)", r.ResultHash, r.RowCount, tc.wantCount)
			}
		})
	}
}
