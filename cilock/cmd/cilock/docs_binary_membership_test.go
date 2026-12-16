// jade:ring local
package main

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

// The docs say, in prose, which attestors and signers the default cilock
// binary carries. They drifted: pages called falco, kube-bench and
// linkerd-check custom-build-only while main.go linked them, and named two
// default signers while main.go linked three (#12072). This test is package
// main, so it compiles exactly the plugin set the release links, and holds
// the docs' claims to it.
//
// Prose cannot be parsed in general, so the claims recognised are a short,
// narrow list (membershipRules), each a phrase the docs use to say what is or
// is not in the default binary. A failure prints the page, the line and the
// sentence. A new way of phrasing a claim needs a new rule here.

const docsRoot = "../../../site/docs"

type membershipRule struct {
	name string
	// re matches one line; check returns what is wrong with the claim, or "".
	re    *regexp.Regexp
	check func(line string, m []string, linked linkedSet) string
}

type linkedSet struct {
	attestors map[string]bool // every rookery attestor plugin directory: blank-imported by main.go or not
	signers   []string        // the signer plugin directories main.go blank-imports
}

var backticked = regexp.MustCompile("`([a-z0-9-]+)`")

// membershipRules is every claim shape this test reads. Keep them narrow.
var membershipRules = []membershipRule{
	{
		name: "attestor said not compiled into the default binary",
		re:   regexp.MustCompile(`not compiled into the default`),
		check: func(line string, _ []string, l linkedSet) string {
			for _, m := range backticked.FindAllStringSubmatch(line, -1) {
				if linked, known := l.attestors[m[1]]; known && linked {
					return "says `" + m[1] + "` is not in the default binary, which links it"
				}
			}
			return ""
		},
	},
	{
		name: "attestor said to need a custom build",
		re:   regexp.MustCompile("Enable in a custom build with `--with github.com/aflock-ai/rookery/plugins/attestors/([a-z0-9-]+)`"),
		check: func(_ string, m []string, l linkedSet) string {
			if l.attestors[m[1]] {
				return "says `" + m[1] + "` needs a custom build; the default binary links it"
			}
			return ""
		},
	},
	{
		name: "attestor said to need rookery-builder",
		re:   regexp.MustCompile("(?:Build cilock with the ([a-z0-9-]+) attestor|`([a-z0-9-]+)` attestor is (?:\\*\\*)?(?:available today via|on) `(?:rookery-builder|presets/all))"),
		check: func(_ string, m []string, l linkedSet) string {
			name := m[1] + m[2]
			if l.attestors[name] {
				return "says `" + name + "` needs rookery-builder; the default binary links it"
			}
			return ""
		},
	},
	{
		name:  "attestor page marked Default binary? No",
		re:    regexp.MustCompile(`^\| Default binary\? \| \*\*No\*\*`),
		check: nil, // checked per page in the test, against the page's own attestor
	},
	{
		name: "default binary said to carry every attestor",
		re:   regexp.MustCompile(`(?i)ships every attestor|signers, every attestor`),
		check: func(line string, _ []string, l linkedSet) string {
			// "every attestor except `x` and `y`" is right when it names
			// every attestor the binary does not link.
			var missing []string
			for name, linked := range l.attestors {
				if !linked && !strings.Contains(line, "`"+name+"`") {
					missing = append(missing, name)
				}
			}
			sort.Strings(missing)
			if len(missing) > 0 {
				return "says the default binary carries every attestor; it does not link " + strings.Join(missing, ", ")
			}
			return ""
		},
	},
	{
		name: "default binary's signers listed",
		re:   regexp.MustCompile(`(?i)(?:default|prebuilt)[^|]*\b(?:binary|release)\b[^|]*signer|signer[^|]*default[^|]*\bbinary\b`),
		check: func(line string, _ []string, l linkedSet) string {
			if !regexp.MustCompile(`\bfulcio\b`).MatchString(line) {
				return "" // a sentence about signers that lists none
			}
			var missing []string
			for _, s := range l.signers {
				if !regexp.MustCompile(`\b` + regexp.QuoteMeta(s) + `\b`).MatchString(line) {
					missing = append(missing, s)
				}
			}
			if len(missing) > 0 {
				return "lists the default binary's signers without " + strings.Join(missing, ", ") + " (it links " + strings.Join(l.signers, ", ") + ")"
			}
			return ""
		},
	},
}

// stagedAttestors are attestor directories that exist ahead of the change that links them. They are
// not in the default binary and are not yet claimed to be, so the "every attestor" rule does not
// count them as missing. An entry is removed in the change that imports the attestor from main.go;
// TestStagedAttestorsAreNotLinked fails while one is still listed after that.
var stagedAttestors = map[string]string{
	"agent-session-usage": "cilock adds it beside the agent-session checkpoint in slice 3 of docs/design/planned/pushgate-compute/tokens-signed.md (#25890)",
}

// linkedPlugins reads what the release links: main.go's blank imports of
// rookery attestor and signer plugins. An attestor directory main.go does not
// import is not in the default binary.
func linkedPlugins(t *testing.T) linkedSet {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	const attestors, signers = "github.com/aflock-ai/rookery/plugins/attestors/", "github.com/aflock-ai/rookery/plugins/signers/"
	l := linkedSet{attestors: map[string]bool{}}
	entries, err := os.ReadDir("../../../plugins/attestors")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			// Linked also when another linked package imports it (platform is
			// registered by cilock itself, not by a blank import in main.go).
			_, registered := attestation.FactoryByName(e.Name())
			if _, staged := stagedAttestors[e.Name()]; staged && !registered {
				continue
			}
			l.attestors[e.Name()] = registered
		}
	}
	// piv_signer.go holds the PIV signer's import behind !no_piv_signer, which
	// the default binary satisfies (#24902).
	piv, err := parser.ParseFile(token.NewFileSet(), "piv_signer.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range append(f.Imports, piv.Imports...) {
		path, _ := strconv.Unquote(imp.Path.Value)
		switch {
		case strings.HasPrefix(path, attestors):
			l.attestors[strings.TrimPrefix(path, attestors)] = true
		case strings.HasPrefix(path, signers):
			l.signers = append(l.signers, strings.TrimPrefix(path, signers))
		}
	}
	sort.Strings(l.signers)
	// What main.go imports registers: the names the docs use resolve in this
	// binary (package main links exactly that set).
	for _, name := range []string{"falco", "kube-bench", "linkerd-check"} {
		if _, ok := attestation.FactoryByName(name); !ok {
			t.Fatalf("main.go imports %s but it does not register under that name", name)
		}
	}
	return l
}

func TestDocsClaimsAboutTheDefaultBinaryMatchWhatItLinks(t *testing.T) {
	l := linkedPlugins(t)
	// Non-vacuous: the release links these, and does not link these.
	for name, want := range map[string]bool{"falco": true, "kube-bench": true, "linkerd-check": true, "sinkhole-flows": false, "vsa": false} {
		if l.attestors[name] != want {
			t.Fatalf("expected %s linked=%v in the default binary; the plugin set changed, update this test", name, want)
		}
	}
	if strings.Join(l.signers, ",") != "file,fulcio,piv" {
		t.Fatalf("the default binary registers signers %v; update this test", l.signers)
	}

	matched := map[string]int{}
	err := filepath.WalkDir(filepath.FromSlash(docsRoot), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasSuffix(path, ".md") || strings.HasSuffix(path, ".mdx")) {
			return err
		}
		raw, err := os.ReadFile(path) //nolint:gosec // the test reads its own docs tree
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(filepath.FromSlash(docsRoot), path)
		page := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(path), ".mdx"), ".md")
		for i, line := range strings.Split(string(raw), "\n") {
			for _, r := range membershipRules {
				m := r.re.FindStringSubmatch(line)
				if m == nil {
					continue
				}
				matched[r.name]++
				reason := ""
				if r.check != nil {
					reason = r.check(line, m, l)
				} else if l.attestors[page] {
					reason = "marks attestor `" + page + "` not in the default binary, which links it"
				}
				if reason != "" {
					t.Errorf("%s:%d %s\n    %s", rel, i+1, reason, strings.TrimSpace(line))
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The correct statements must still be read, or a rule went dead.
	for _, r := range []string{"attestor page marked Default binary? No", "default binary's signers listed"} {
		if matched[r] == 0 {
			t.Errorf("rule %q matched no line in the docs; it no longer reads the claims it was written for", r)
		}
	}
}

// A staged attestor that main.go links is no longer staged: the exception is removed with the import.
func TestStagedAttestorsAreNotLinked(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	const attestors = "github.com/aflock-ai/rookery/plugins/attestors/"
	for _, imp := range f.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if why, staged := stagedAttestors[strings.TrimPrefix(path, attestors)]; staged && strings.HasPrefix(path, attestors) {
			t.Errorf("main.go links %s, which is still listed as %q; remove it from stagedAttestors", path, why)
		}
	}
	for name, why := range stagedAttestors {
		if _, linked := attestation.FactoryByName(name); linked {
			t.Errorf("%s registers in this binary but is still listed as %q; remove it from stagedAttestors", name, why)
		}
	}
}

// nix was staged until it was linked; it is linked now, so the exception for it is gone and the
// docs' "every attestor" claims are held to it like any other.
func TestNixIsLinkedAndNoLongerStaged(t *testing.T) {
	if _, staged := stagedAttestors["nix"]; staged {
		t.Fatal("nix is still listed in stagedAttestors")
	}
	l := linkedPlugins(t)
	if !l.attestors["nix"] {
		t.Fatal("nix is not linked by the default binary")
	}
}
