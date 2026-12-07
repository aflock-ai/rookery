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

// jade:ring local

package catalog

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

var codeRE = regexp.MustCompile(`^(daemon|protocol|node-signer|runner|ci)-[a-z0-9]+(-[a-z0-9]+)*$`)

// Every entry is complete, and obeys the cilockd.md §4.5 field rules.
func TestEntriesAreComplete(t *testing.T) {
	for _, problem := range validate(entries) {
		t.Error(problem)
	}
}

// A retryable entry that loses its wait is caught too: retry_without_changes
// true with retry_after null is the shape #16565 found on five codes.
func TestValidateCatchesARetryWithNoWait(t *testing.T) {
	mutated := append([]Entry(nil), entries...)
	n := 0
	for i := range mutated {
		if mutated[i].RetryWithoutChanges {
			mutated[i].RetryAfter = 0
			n++
		}
	}
	if n == 0 {
		t.Fatal("no retryable entry is catalogued; the check would pass vacuously")
	}
	if got := validate(mutated); len(got) != n {
		t.Errorf("validate found %d problems for %d retryable entries with no wait: %v", len(got), n, got)
	}
}

// Proof 4 of D0: the check goes red on a removed first line, a removed remedy,
// and a field-rule violation, so it cannot pass vacuously.
func TestValidateCatchesARemovedFirstLine(t *testing.T) {
	for name, mutate := range map[string]func(*Entry){
		"first line removed": func(e *Entry) { e.FirstLine = "" },
		"first line split":   func(e *Entry) { e.FirstLine += "\nsecond" },
		"remedy removed":     func(e *Entry) { e.Remedy = " " },
		"retry without none": func(e *Entry) { e.RetryWithoutChanges = true },
		"unjudged not none":  func(e *Entry) { e.Evaluated = false },
		"wait on a final":    func(e *Entry) { e.RetryAfter = time.Second },
	} {
		mutated := append([]Entry(nil), entries...)
		mutate(&mutated[0])
		if got := validate(mutated); len(got) == 0 {
			t.Errorf("%s: validate passed %+v", name, mutated[0])
		}
	}
}

func validate(list []Entry) []string {
	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	seen := map[string]bool{}
	for _, e := range list {
		if !codeRE.MatchString(e.Code) {
			bad("%q is not a refusal code spelling", e.Code)
		}
		if seen[e.Code] {
			bad("%s: catalogued twice", e.Code)
		}
		seen[e.Code] = true
		switch e.Actor {
		case ActorAgent, ActorHuman, ActorOperator, ActorNone:
		default:
			bad("%s: actor %q is not agent, human, operator or none", e.Code, e.Actor)
		}
		if strings.TrimSpace(e.FirstLine) == "" || strings.ContainsAny(e.FirstLine, "\r\n") {
			bad("%s: first line %q must be one non-empty line", e.Code, e.FirstLine)
		}
		if strings.TrimSpace(e.Remedy) == "" {
			bad("%s: no remedy", e.Code)
		}
		if e.Binding == "" {
			bad("%s: no failed_binding", e.Code)
		}
		if e.RetryWithoutChanges && e.Actor != ActorNone {
			bad("%s: retry_without_changes true appears only with actor none, not %s", e.Code, e.Actor)
		}
		if e.RetryWithoutChanges != (e.RetryAfter > 0) {
			bad("%s: retry_without_changes %v needs a retry_after exactly when it is true, has wait %v", e.Code, e.RetryWithoutChanges, e.RetryAfter)
		}
		if !e.Evaluated && e.Actor != ActorNone {
			bad("%s: evaluated false pairs only with actor none, not %s", e.Code, e.Actor)
		}
	}
	return problems
}

// The join against the node signer's wire: every refusal code a node signer
// can answer (nodeevidence.SignerRefusalCodes) is catalogued, and every
// node-signer code catalogued is one it can answer (alps2-node-signer.md
// section 8, audit F9: the node plane uses the one catalogue).
func TestJoinCatalogWithNodeSigner(t *testing.T) {
	wire := map[string]bool{}
	for _, c := range nodeevidence.SignerRefusalCodes {
		wire[c] = true
		if _, ok := Lookup(c); !ok {
			t.Errorf("node signer code %s is not catalogued", c)
		}
	}
	n := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Code, "node-signer-") {
			n++
			if !wire[e.Code] {
				t.Errorf("%s is catalogued but no node signer answers it", e.Code)
			}
		}
	}
	if n == 0 {
		t.Fatal("no node-signer code is catalogued; the join would pass vacuously")
	}
}

// The join against the runner socket's wire: every refusal code the runner
// socket can answer (nodeevidence.RunnerRefusalCodes) is catalogued, and
// every runner- code catalogued is one it can answer (cilockd-slsa-build-l3.md
// section 5.4: "The codes are catalogue entries in internal/cilockd/catalog").
func TestJoinCatalogWithRunnerSocket(t *testing.T) {
	wire := map[string]bool{}
	for _, c := range nodeevidence.RunnerRefusalCodes {
		wire[c] = true
		if _, ok := Lookup(c); !ok {
			t.Errorf("runner socket code %s is not catalogued", c)
		}
	}
	n := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Code, "runner-") {
			n++
			if !wire[e.Code] {
				t.Errorf("%s is catalogued but the runner socket never answers it", e.Code)
			}
		}
	}
	if n == 0 {
		t.Fatal("no runner- code is catalogued; the join would pass vacuously")
	}
}

// Render puts the first line first and a parseable cilockd-refusal: line
// second, carrying the entry's own code, actor and retry. A retryable code
// carries the instant to wait until, which is the catalog's wait from now and
// never earlier; every other code carries retry_after null.
func TestRenderLine(t *testing.T) {
	for _, e := range All() {
		before := time.Now()
		out, err := Render(e.Code, map[string]string{"k": "v"})
		if err != nil {
			t.Fatalf("%s: %v", e.Code, err)
		}
		lines := strings.Split(out, "\n")
		if len(lines) != 2 || lines[0] != e.FirstLine {
			t.Fatalf("%s: rendered %q, want the first line then the refusal line", e.Code, out)
		}
		m, ok := ParseLine(lines[1])
		if !ok {
			t.Fatalf("%s: %q does not parse as a cilockd-refusal: line", e.Code, lines[1])
		}
		rem, _ := m["remediation"].(map[string]any)
		if m["code"] != e.Code || m["decision"] != "REFUSED" || m["evaluated"] != e.Evaluated ||
			m["retry_without_changes"] != e.RetryWithoutChanges || m["failed_binding"] != e.Binding ||
			rem == nil || rem["actor"] != e.Actor || rem["command"] != nil {
			t.Fatalf("%s: rendered object %v disagrees with the entry", e.Code, m)
		}
		checkRetryAfter(t, e.Code, m, e.RetryWithoutChanges, before, e.RetryAfter)
	}
	if _, err := Render("daemon-not-a-code", nil); err == nil {
		t.Fatal("an uncatalogued code rendered; it must be an error, never an invented refusal")
	}
	if _, ok := ParseLine("pushgate-challenge: {}"); ok {
		t.Fatal("ParseLine accepted another prefix")
	}
}

// checkRetryAfter asserts the object's retry_after: null when the code is not
// retryable, else an RFC 3339 instant no earlier than before+wait and at most
// a few seconds after it.
func checkRetryAfter(t *testing.T, code string, m map[string]any, retry bool, before time.Time, wait time.Duration) {
	t.Helper()
	raw, present := m["retry_after"]
	if !present {
		t.Fatalf("%s: retry_after is missing; it is null or an instant, never absent", code)
	}
	if !retry {
		if raw != nil {
			t.Fatalf("%s: retry_after %v on a code an unchanged retry cannot clear", code, raw)
		}
		return
	}
	s, ok := raw.(string)
	if !ok {
		t.Fatalf("%s: retry_without_changes true but retry_after is %v", code, raw)
	}
	at, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("%s: retry_after %q is not RFC 3339: %v", code, s, err)
	}
	// Untruncated: retry_after is rounded up, so it is never before the exact instant (a round-down would be).
	earliest := before.Add(wait)
	if at.Before(earliest) || at.After(earliest.Add(5*time.Second)) {
		t.Fatalf("%s: retry_after %s, want %s or up to 5s after it", code, s, earliest.Format(time.RFC3339))
	}
}

// RenderRetryAfter carries the wait the emitter named, not the catalog's, and
// refuses a wait on a code that is not retryable or a wait that is not
// positive, since either would put a retry_after where the field rules forbid
// one.
func TestRenderRetryAfter(t *testing.T) {
	before := time.Now()
	out, err := RenderRetryAfter(nodeevidence.RefuseSignerThrottled, nil, 41*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, line, _ := strings.Cut(out, "\n")
	m, ok := ParseLine(line)
	if !ok {
		t.Fatalf("%q does not parse", out)
	}
	checkRetryAfter(t, nodeevidence.RefuseSignerThrottled, m, true, before, 41*time.Second)

	for name, c := range map[string]struct {
		code string
		wait time.Duration
	}{
		"final code":    {nodeevidence.RefuseSignerQuota, time.Second},
		"zero wait":     {nodeevidence.RefuseSignerThrottled, 0},
		"negative wait": {nodeevidence.RefuseSignerThrottled, -time.Second},
		"uncatalogued":  {"daemon-not-a-code", time.Second},
	} {
		if out, err := RenderRetryAfter(c.code, nil, c.wait); err == nil {
			t.Errorf("%s: rendered %q, want an error", name, out)
		}
	}
}

// emitted is one newRefusal call in package cilockd.
type emitted struct {
	code, binding, actor string
	pos                  string
}

// The join against the code: every Code* constant package cilockd declares is
// catalogued, and every newRefusal call names the catalogued actor and
// binding. A refusal a lane adds without a catalog entry, or with an actor
// that disagrees, turns this red.
func TestJoinCatalogWithEmitters(t *testing.T) {
	consts, calls := parseCilockd(t, "..")
	if len(calls) == 0 {
		t.Fatal("found no newRefusal call in ../*.go; the join would pass vacuously")
	}
	for name, code := range consts {
		if !strings.HasPrefix(name, "Code") {
			continue
		}
		if _, ok := Lookup(code); !ok {
			t.Errorf("cilockd.%s = %q is emitted but not catalogued", name, code)
		}
	}
	for _, c := range calls {
		e, ok := Lookup(c.code)
		if !ok {
			t.Errorf("%s: newRefusal(%q) is not catalogued", c.pos, c.code)
			continue
		}
		if c.actor != e.Actor {
			t.Errorf("%s: %s emitted with actor %q, catalogued %q", c.pos, c.code, c.actor, e.Actor)
		}
		if c.binding != e.Binding {
			t.Errorf("%s: %s emitted with binding %q, catalogued %q", c.pos, c.code, c.binding, e.Binding)
		}
	}
}

// parseCilockd reads the non-test Go files in dir and returns its string
// constants and its newRefusal(code, binding, actor, ...) calls, resolved to
// values. A call whose arguments are not a constant or a literal fails the
// test rather than being skipped.
func parseCilockd(t *testing.T, dir string) (map[string]string, []emitted) {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		// The Windows matrix runs test binaries cross-compiled elsewhere,
		// with no checkout beside them. Inside the cilock module (its
		// go.mod is three levels up) a package with no source fails.
		if _, err := os.Stat(filepath.Join(dir, "..", "..", "go.mod")); err != nil {
			t.Skip("not inside the cilock module, so package cilockd's source is absent by construction")
		}
		t.Fatalf("no Go source in %s, inside the cilock module", dir)
	}
	consts := map[string]string{}
	var parsed []*ast.File
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, af)
		for _, d := range af.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, s := range gd.Specs {
				vs := s.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if i < len(vs.Values) {
						if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							v, _ := strconv.Unquote(lit.Value)
							consts[n.Name] = v
						}
					}
				}
			}
		}
	}
	resolve := func(e ast.Expr) (string, bool) {
		switch x := e.(type) {
		case *ast.Ident:
			v, ok := consts[x.Name]
			return v, ok
		case *ast.BasicLit:
			v, err := strconv.Unquote(x.Value)
			return v, err == nil
		}
		return "", false
	}
	var calls []emitted
	for _, af := range parsed {
		ast.Inspect(af, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "newRefusal" {
				return true
			}
			pos := fset.Position(call.Pos()).String()
			if len(call.Args) < 3 {
				t.Errorf("%s: newRefusal with %d arguments", pos, len(call.Args))
				return true
			}
			code, ok1 := resolve(call.Args[0])
			binding, ok2 := resolve(call.Args[1])
			actor, ok3 := resolve(call.Args[2])
			if !ok1 || !ok2 || !ok3 {
				t.Errorf("%s: newRefusal arguments are not constants the join can read", pos)
				return true
			}
			calls = append(calls, emitted{code: code, binding: binding, actor: actor, pos: pos})
			return true
		})
	}
	return consts, calls
}

// docRow is one code's row in a design table that has an actor column.
type docRow struct {
	actor, retry string // retry is "" when the table has no retry column
	where        string
}

// The join against the design tables (the README's "parse the three refusal
// tables and join them"): every entry is in cilockd.md §4.5, and wherever a
// code appears in a table of cilockd.md, cilockd-ux.md or
// cilockd-execution-model.md that has an actor or retry column, the catalog
// agrees with it. Skipped only where the design docs are not in the checkout
// (the rookery mirror carries no judge docs).
func TestJoinCatalogWithDesignTables(t *testing.T) {
	root := findDocs(t)
	rows := map[string][]docRow{}
	for _, name := range []string{"cilockd.md", "cilockd-ux.md", "cilockd-execution-model.md"} {
		readTables(t, filepath.Join(root, name), name, rows)
	}
	for _, e := range All() {
		found, normative := rows[e.Code], false
		for _, r := range found {
			if strings.HasPrefix(r.where, "cilockd.md:") {
				normative = true
			}
			if r.actor != "" && r.actor != e.Actor {
				t.Errorf("%s: catalog actor %q, %s says %q", e.Code, e.Actor, r.where, r.actor)
			}
			if r.retry != "" && r.retry != strconv.FormatBool(e.RetryWithoutChanges) {
				t.Errorf("%s: catalog retry_without_changes %v, %s says %s", e.Code, e.RetryWithoutChanges, r.where, r.retry)
			}
		}
		if !normative {
			t.Errorf("%s: catalogued but absent from cilockd.md §4.5's table", e.Code)
		}
	}
}

// findDocs returns the judge checkout's docs/design/cilockd. Only a test
// binary outside any judge checkout (the rookery mirror, or the Windows matrix
// running binaries built elsewhere) skips; inside one, a missing or unreadable
// design document fails in readTables instead of skipping the join.
func findDocs(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		// jade/go.mod marks the judge repository root.
		if _, err := os.Stat(filepath.Join(dir, "jade", "go.mod")); err == nil {
			return filepath.Join(dir, "docs", "design", "cilockd")
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Skip("not inside a judge checkout, so the design documents are absent by construction")
		}
		dir = parent
	}
}

var backtickRE = regexp.MustCompile("`([^`]+)`")

// readTables collects, for every markdown table whose header names an actor
// or a retry column, the codes in each row's first cell with that row's actor
// and retry_without_changes.
func readTables(t *testing.T, path, name string, rows map[string][]docRow) {
	t.Helper()
	f, err := os.Open(path) // #nosec G304 -- a fixed design-doc path found by walking up from the test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var header []string
	actorCol, retryCol, line := -1, -1, 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if !strings.HasPrefix(text, "|") {
			header, actorCol, retryCol = nil, -1, -1
			continue
		}
		cells := splitRow(text)
		if header == nil {
			header = cells
			for i, h := range header {
				h = strings.ToLower(strings.Trim(h, "` *"))
				switch {
				case h == "actor":
					actorCol = i
				case strings.HasPrefix(h, "retry"):
					retryCol = i
				}
			}
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(cells[0]), "---") || (actorCol < 0 && retryCol < 0) {
			continue
		}
		for _, m := range backtickRE.FindAllStringSubmatch(cells[0], -1) {
			if !codeRE.MatchString(m[1]) {
				continue
			}
			r := docRow{where: name + ":" + strconv.Itoa(line)}
			if actorCol >= 0 && actorCol < len(cells) {
				r.actor = firstWord(cells[actorCol])
			}
			if retryCol >= 0 && retryCol < len(cells) {
				r.retry = firstWord(cells[retryCol])
			}
			rows[m[1]] = append(rows[m[1]], r)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
}

// splitRow splits a markdown row on unescaped pipes outside backticks.
func splitRow(row string) []string {
	row = strings.TrimSpace(row)
	row = strings.TrimPrefix(row, "|")
	row = strings.TrimSuffix(row, "|")
	var cells []string
	var b strings.Builder
	inTick := false
	for i := 0; i < len(row); i++ {
		c := row[i]
		switch {
		case c == '\\' && i+1 < len(row) && row[i+1] == '|':
			b.WriteByte('|')
			i++
		case c == '`':
			inTick = !inTick
			b.WriteByte(c)
		case c == '|' && !inTick:
			cells = append(cells, strings.TrimSpace(b.String()))
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	return append(cells, strings.TrimSpace(b.String()))
}

func firstWord(cell string) string {
	cell = strings.ToLower(strings.Trim(strings.TrimSpace(cell), "`*"))
	if i := strings.IndexAny(cell, " (;,*`"); i >= 0 {
		cell = cell[:i]
	}
	return cell
}
