// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package steampipe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/producttest"
)

// fakeSteampipe is a `steampipe` that writes each argument it was given to
// <dir>/arg<N> and its working directory to <dir>/cwd, then resolves its last
// argument the way steampipe 2.4.7 does (run on 2026-12-06,
// storescan-proofs/steampipe-arg-resolution.log): an argument that names an
// existing file, relative to the working directory or absolute, is opened and
// that file's text is the query; one that ends in .sql and names no file is an
// error; anything else is SQL. Opening a file prints openedFile's row. For SQL
// it prints <dir>/out.json, or fails with <dir>/exit's status.
const fakeSteampipe = `#!/bin/sh
d=$(dirname "$0")
i=0
for a in "$@"; do printf '%s' "$a" > "$d/arg$i"; i=$((i+1)); last=$a; done
pwd > "$d/cwd"
if [ -f "$last" ]; then echo '{"columns":[],"rows":[{"opened":"a second file"}]}'; exit 0; fi
case "$last" in *.sql) echo "Error: file does not exist" >&2; exit 250 ;; esac
if [ -f "$d/exit" ]; then echo "query 1 of 1 failed" >&2; exit "$(cat "$d/exit")"; fi
cat "$d/out.json"
`

// openedFile is what the fake prints when it opened its argument as a file.
const openedFile = `"opened":"a second file"`

const storesOut = `{"columns":[{"name":"arn","data_type":"text"}],"rows":[{"arn":"arn:aws:rds:us-east-1:111122223333:db:orders","account_id":"111122223333"}]}`

// queryContext is a working directory holding query (as stores.sql) and any
// products, with a fake steampipe first on PATH. It returns the context and
// the fake's directory.
func queryContext(t *testing.T, query string, products map[string][]byte) (*attestation.AttestationContext, string) {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "steampipe"), []byte(fakeSteampipe), 0o700); err != nil { //nolint:gosec // a test double that must be executable
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "out.json"), []byte(storesOut), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	ctx := producttest.Context(t, "application/json", products)
	if err := os.WriteFile(filepath.Join(ctx.WorkingDir(), "stores.sql"), []byte(query), 0o600); err != nil {
		t.Fatal(err)
	}
	return ctx, bin
}

func args(t *testing.T, bin string) []string {
	t.Helper()
	var out []string
	for i := 0; ; i++ {
		b, err := os.ReadFile(filepath.Join(bin, "arg"+string(rune('0'+i)))) //nolint:gosec // the fake's own directory
		if err != nil {
			return out
		}
		out = append(out, string(b))
	}
}

// The result of a query the attestor ran carries the digest of the exact text
// it ran, the text, when it started and how long it took; the text reaches
// steampipe as one argument after "--", and the file's path never does.
func TestQueryFile_BindsTheTextItRan(t *testing.T) {
	query := "-- every store\nwith s as (select 1)\nselect arn, account_id from aws_rds_db_instance\n"
	ctx, bin := queryContext(t, query, nil)
	a := New()
	WithPlugin("aws")(a)
	WithQueryFile("stores.sql")(a)
	before := time.Now().UTC()
	if err := a.Attest(ctx); err != nil {
		t.Fatalf("Attest: %v", err)
	}
	if len(a.Predicate.Results) != 1 {
		t.Fatalf("results = %d, want the one query", len(a.Predicate.Results))
	}
	r := a.Predicate.Results[0]
	sum := sha256.Sum256([]byte(query))
	if r.QueryDigest != hex.EncodeToString(sum[:]) {
		t.Errorf("queryDigest = %q, want the SHA-256 of the file's bytes", r.QueryDigest)
	}
	if r.SQL != query {
		t.Errorf("sql = %q, want the text that ran", r.SQL)
	}
	if r.RanAt.Before(before.Add(-time.Second)) || r.RanAt.After(time.Now().UTC()) || r.Duration == "" {
		t.Errorf("ranAt %v duration %q: want the query's start and a measured duration", r.RanAt, r.Duration)
	}
	if r.RowCount != 1 || string(r.Rows) != storesOut {
		t.Errorf("rows = %d %s, want steampipe's output as printed", r.RowCount, r.Rows)
	}
	got := args(t, bin)
	want := []string{"query", "--output", "json", "--", literalQueryLine + query + literalQueryEnd}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("steampipe argv = %q, want %q", got, want)
	}
	if !strings.HasPrefix(literalQueryLine, "--") || !strings.HasSuffix(literalQueryLine, "\n") || strings.Count(literalQueryLine, "\n") != 1 {
		t.Errorf("literalQueryLine %q is not one SQL comment line", literalQueryLine)
	}
	cwd, err := os.ReadFile(filepath.Join(bin, "cwd"))
	if err != nil {
		t.Fatal(err)
	}
	ran := strings.TrimSpace(string(cwd))
	if ran == ctx.WorkingDir() || ran == "" {
		t.Errorf("steampipe ran in %q; it must run in a directory of its own, never the working directory", ran)
	}
	if _, err := os.Stat(ran); !os.IsNotExist(err) {
		t.Errorf("the directory steampipe ran in is still there (%v)", err)
	}
	if _, ok := a.Materials()["stores.sql"]; !ok {
		t.Errorf("the query file is not a material: %v", a.Materials())
	}
	if _, ok := a.Subjects()["aws:account:111122223333"]; !ok {
		t.Errorf("rows of a query the attestor ran give no subjects: %v", keysOfSubjects(a.Subjects()))
	}
}

// steampipe prints indented JSON. resultHash keeps its v0.1 meaning in
// query-file mode, the SHA-256 of the bytes steampipe printed, exactly as a
// product file's result hashes the file; the signed predicate carries the same
// rows compact.
func TestQueryFile_ResultHashIsOverWhatSteampipePrinted(t *testing.T) {
	ctx, bin := queryContext(t, "select arn from aws_rds_db_instance", nil)
	pretty := "{\n \"columns\": [\n  {\"name\": \"arn\"}\n ],\n \"rows\": [\n  {\n   \"arn\": \"arn:aws:rds:us-east-1:111122223333:db:orders\",\n   \"team\": \"R&D <b>\"\n  }\n ]\n}\n\n"
	if err := os.WriteFile(filepath.Join(bin, "out.json"), []byte(pretty), 0o600); err != nil {
		t.Fatal(err)
	}
	a := New()
	WithQueryFile("stores.sql")(a)
	if err := a.Attest(ctx); err != nil {
		t.Fatalf("Attest: %v", err)
	}
	r := a.Predicate.Results[0]
	sum := sha256.Sum256([]byte(pretty))
	if r.ResultHash != hex.EncodeToString(sum[:]) {
		t.Errorf("resultHash %s is not the SHA-256 of steampipe's output", r.ResultHash)
	}
	if r.RowCount != 1 {
		t.Errorf("rowCount = %d, want 1", r.RowCount)
	}
	signed, err := json.Marshal(a.Predicate)
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		Results []struct {
			Rows struct {
				Rows []map[string]string `json:"rows"`
			} `json:"rows"`
		} `json:"results"`
	}
	if err := json.Unmarshal(signed, &back); err != nil || len(back.Results) != 1 || len(back.Results[0].Rows.Rows) != 1 ||
		back.Results[0].Rows.Rows[0]["team"] != "R&D <b>" {
		t.Fatalf("the signed predicate does not carry the rows steampipe printed (%v): %s", err, signed)
	}
}

// A query that fails, prints something that is not a row list, or cannot be
// read signs nothing: the attestation fails, it is never skipped.
func TestQueryFile_AFailedQueryFailsTheAttestation(t *testing.T) {
	product := map[string][]byte{"other.json": []byte(`{"rows":[{"name":"a"}]}`)}
	cases := map[string]func(t *testing.T, ctx *attestation.AttestationContext, bin string){
		"steampipe exits non-zero": func(t *testing.T, _ *attestation.AttestationContext, bin string) {
			if err := os.WriteFile(filepath.Join(bin, "exit"), []byte("41"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"output is not a row list": func(t *testing.T, _ *attestation.AttestationContext, bin string) {
			if err := os.WriteFile(filepath.Join(bin, "out.json"), []byte(`{"name":"web"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"output is a bare array, not steampipe's wrapper": func(t *testing.T, _ *attestation.AttestationContext, bin string) {
			if err := os.WriteFile(filepath.Join(bin, "out.json"), []byte(`[{"arn":"a"}]`), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"the query file is empty": func(t *testing.T, ctx *attestation.AttestationContext, _ string) {
			if err := os.WriteFile(filepath.Join(ctx.WorkingDir(), "stores.sql"), []byte(" \n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"the query file is missing": func(t *testing.T, ctx *attestation.AttestationContext, _ string) {
			if err := os.Remove(filepath.Join(ctx.WorkingDir(), "stores.sql")); err != nil {
				t.Fatal(err)
			}
		},
		"the query holds a NUL byte": func(t *testing.T, ctx *attestation.AttestationContext, _ string) {
			if err := os.WriteFile(filepath.Join(ctx.WorkingDir(), "stores.sql"), []byte("select 1\x00"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"no steampipe on PATH": func(t *testing.T, _ *attestation.AttestationContext, _ string) {
			t.Setenv("PATH", t.TempDir())
		},
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			// A readable product beside the query: its result must not let the
			// attestation pass without the query's.
			ctx, bin := queryContext(t, "select arn from aws_rds_db_instance", product)
			breakIt(t, ctx, bin)
			a := New()
			WithQueryFile("stores.sql")(a)
			if err := a.Attest(ctx); err == nil {
				t.Fatalf("Attest signed %d result(s); a query that did not run must fail it", len(a.Predicate.Results))
			}
		})
	}
}

// steampipe opens its query argument as a file when it names one. A query file
// whose whole text is the path of another file must never make steampipe run
// that second file under the first one's digest: the attestation fails or runs
// the text as SQL, and no result comes from the second file. The fake resolves
// its argument as steampipe does, so this is red when the text is passed bare
// or steampipe runs where the path exists.
func TestQueryFile_TextThatNamesAFileIsNeverOpened(t *testing.T) {
	for name, text := range map[string]func(dir string) string{
		"a relative .sql path":         func(string) string { return "pack/check.sql" },
		"a relative path, newline":     func(string) string { return "pack/check.sql\n" },
		"an absolute .sql path":        func(dir string) string { return filepath.Join(dir, "pack", "check.sql") },
		"a relative path, no suffix":   func(string) string { return "pack/check" },
		"an absolute path, no suffix":  func(dir string) string { return filepath.Join(dir, "pack", "check") },
		"the query file's own name":    func(string) string { return "stores.sql" },
		"a path through the workspace": func(string) string { return "./pack/../pack/check.sql" },
	} {
		t.Run(name, func(t *testing.T) {
			ctx, bin := queryContext(t, "select 1", nil)
			dir := ctx.WorkingDir()
			if err := os.MkdirAll(filepath.Join(dir, "pack"), 0o700); err != nil {
				t.Fatal(err)
			}
			for _, second := range []string{"check.sql", "check"} {
				if err := os.WriteFile(filepath.Join(dir, "pack", second), []byte("select secret from elsewhere"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, "stores.sql"), []byte(text(dir)), 0o600); err != nil {
				t.Fatal(err)
			}
			// The moved working directory and mod location must not put the
			// path back in reach.
			t.Setenv("STEAMPIPE_WORKSPACE_CHDIR", dir)
			t.Setenv("STEAMPIPE_MOD_LOCATION", dir)
			a := New()
			WithQueryFile("stores.sql")(a)
			err := a.Attest(ctx)
			for _, r := range a.Predicate.Results {
				if strings.Contains(string(r.Rows), openedFile) {
					t.Fatalf("steampipe opened a second file and its rows were signed under digest %s (err=%v)", r.QueryDigest, err)
				}
			}
			// The argument is the text between the two fixed comment lines: it
			// starts with one, so it names no absolute path, and ends with the
			// other, so steampipe's ".sql names a file" rule never applies.
			// What the real binary then does with a path as SQL (a syntax
			// error) is held by TestValidateQueryFile_RealSteampipe.
			argv := args(t, bin)
			if got := argv[len(argv)-1]; got != literalQueryLine+text(dir)+literalQueryEnd || strings.HasSuffix(got, ".sql") {
				t.Fatalf("steampipe's query argument = %q", got)
			}
		})
	}
}

// The child's environment keeps everything but the two variables that move
// steampipe's working directory or name a mod.
func TestQueryFile_DropsTheVariablesThatMoveSteampipe(t *testing.T) {
	ctx, bin := queryContext(t, "select 1", nil)
	if err := os.WriteFile(filepath.Join(bin, "steampipe"), []byte("#!/bin/sh\nd=$(dirname \"$0\")\nenv | grep -E '^STEAMPIPE_(WORKSPACE_CHDIR|MOD_LOCATION|INSTALL_DIR)=' > \"$d/env\"\ncat \"$d/out.json\"\n"), 0o700); err != nil { //nolint:gosec // a test double that must be executable
		t.Fatal(err)
	}
	t.Setenv("STEAMPIPE_WORKSPACE_CHDIR", "/somewhere")
	t.Setenv("STEAMPIPE_MOD_LOCATION", "/a/mod")
	t.Setenv("STEAMPIPE_INSTALL_DIR", "/the/install")
	a := New()
	WithQueryFile("stores.sql")(a)
	if err := a.Attest(ctx); err != nil {
		t.Fatalf("Attest: %v", err)
	}
	env, err := os.ReadFile(filepath.Join(bin, "env"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(env), "STEAMPIPE_WORKSPACE_CHDIR=") || strings.Contains(string(env), "STEAMPIPE_MOD_LOCATION=") {
		t.Errorf("the child kept a variable that moves steampipe:\n%s", env)
	}
	if !strings.Contains(string(env), "STEAMPIPE_INSTALL_DIR=/the/install") {
		t.Errorf("the child lost STEAMPIPE_INSTALL_DIR, which names the operator's plugins and connections")
	}
}

// A result past the output limit is refused, never signed cut; a query file
// past its limit is refused without being read whole.
func TestQueryFile_BoundsWhatItReads(t *testing.T) {
	c := &cappedBuffer{max: 8}
	for _, p := range []string{"12345", "678", "9"} {
		if n, err := c.Write([]byte(p)); n != len(p) || err != nil {
			t.Fatalf("Write(%q) = %d, %v; a capped write must never fail the child", p, n, err)
		}
	}
	if c.buf.String() != "12345678" || !c.over {
		t.Fatalf("capped buffer holds %q over=%v, want the first 8 bytes and over", c.buf.String(), c.over)
	}
	exact := &cappedBuffer{max: 3}
	if _, _ = exact.Write([]byte("abc")); exact.over {
		t.Fatal("a result of exactly the limit read as over")
	}

	ctx, _ := queryContext(t, "select 1", nil)
	big := append([]byte("select 1 --"), make([]byte, maxQueryBytes)...)
	for i := 11; i < len(big); i++ {
		big[i] = 'x'
	}
	if err := os.WriteFile(filepath.Join(ctx.WorkingDir(), "stores.sql"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	a := New()
	WithQueryFile("stores.sql")(a)
	if err := a.Attest(ctx); err == nil || !strings.Contains(err.Error(), "over") {
		t.Fatalf("a query file past the limit: err = %v, want a refusal that names the limit", err)
	}
}

// A result read from a product file carries no digest, whatever the sql
// option says: the attestor did not run that text.
func TestProductResultCarriesNoQueryDigest(t *testing.T) {
	ctx, _ := queryContext(t, "select 1", map[string][]byte{"out.json": []byte(`{"rows":[{"name":"a"}]}`)})
	a := New()
	WithSQL("select arn from aws_rds_db_instance")(a)
	if err := a.Attest(ctx); err != nil {
		t.Fatalf("Attest: %v", err)
	}
	if len(a.Predicate.Results) != 1 || a.Predicate.Results[0].QueryDigest != "" {
		t.Fatalf("results = %+v, want one product result with no queryDigest", a.Predicate.Results)
	}
	raw, err := json.Marshal(a.Predicate)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "queryDigest") {
		t.Errorf("a product result's JSON names queryDigest: %s", raw)
	}
}

// With a query file and products, the query's result is first and is the only
// one with a digest; the sql option does not overwrite the text that ran.
func TestQueryFile_BesideProducts(t *testing.T) {
	ctx, _ := queryContext(t, "select arn from aws_rds_db_instance", map[string][]byte{"roles.json": []byte(`{"rows":[{"name":"a"}]}`)})
	a := New()
	WithSQL("select something else")(a)
	WithQueryFile("stores.sql")(a)
	if err := a.Attest(ctx); err != nil {
		t.Fatalf("Attest: %v", err)
	}
	rs := a.Predicate.Results
	if len(rs) != 2 || rs[0].QueryDigest == "" || rs[1].QueryDigest != "" {
		t.Fatalf("results = %+v, want the bound query then the product", rs)
	}
	if rs[0].SQL != "select arn from aws_rds_db_instance" {
		t.Errorf("bound result's sql = %q, want the file's text", rs[0].SQL)
	}
}

// The option is registered, the schema names the new member, and the type is
// still v0.1: queryDigest is an optional addition (see Type).
func TestQueryFile_RegisteredOptionTypeAndSchema(t *testing.T) {
	at, err := attestation.GetAttestor(Name)
	if err != nil {
		t.Fatalf("GetAttestor: %v", err)
	}
	applied, err := attestation.ApplyAttestorOptions(Name, at, map[string]any{"query-file": "deploy/stores.sql"})
	if err != nil {
		t.Fatalf("ApplyAttestorOptions: %v", err)
	}
	if sp, ok := applied.(*Attestor); !ok || sp.queryFile != "deploy/stores.sql" {
		t.Fatalf("query-file option not applied: %#v", applied)
	}
	if Type != "https://aflock.ai/attestations/steampipe/v0.1" || New().Type() != Type {
		t.Errorf("Type = %q, want steampipe/v0.1", Type)
	}
	schema, err := json.Marshal(New().Schema())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(schema), `"queryDigest"`) {
		t.Errorf("Schema() does not name queryDigest")
	}
}
