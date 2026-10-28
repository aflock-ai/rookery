// jade:ring local
package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

// cilock is the observation end of a split system: it records what a build
// did and signs it, and the platform that reads the attestation holds the
// hash index, the advisories, the fix data and the matcher rules. The Lean
// model formal/client-platform-split in the judge repository proves the
// split sound when the client is Data-blind (observe_blind) and shows that a
// client which consults that data, even only to decide what to hash, reveals
// it (filter_blind_iff, idx_reveals) and can make the platform's verdict
// wrong (idx_breaks). Typing makes the model's client Data-blind. These two
// checks give the Go client the same shape: it links no platform module and
// carries no platform data.

// platformModulePrefix is the module path of the proprietary platform. No
// module under it may be linked into cilock.
const platformModulePrefix = "github.com/testifysec/"

// TestCilockLinksNoPlatformModule reads the module list of this test binary,
// which is package main and so links exactly what the release links.
func TestCilockLinksNoPlatformModule(t *testing.T) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("no build info in the test binary: the module list cannot be checked")
	}
	if len(bi.Deps) == 0 {
		t.Fatal("the build info lists no dependencies: the module list cannot be checked")
	}
	for _, d := range bi.Deps {
		if strings.HasPrefix(d.Path, platformModulePrefix) {
			t.Errorf("cilock links %s: the open-source client must not link platform code", d.Path)
		}
		if d.Replace != nil && strings.HasPrefix(d.Replace.Path, platformModulePrefix) {
			t.Errorf("cilock replaces %s with %s: the open-source client must not link platform code", d.Path, d.Replace.Path)
		}
	}
}

// platformDataMarkers are strings that appear in the platform's private data
// formats (node-signed index snapshots, vector files, fix-summary rows) and
// in the platform packages that hold them. Built by concatenation so this
// file does not match itself.
var platformDataMarkers = []string{
	"vulnhash" + "-snapshot/",
	"vulnhash" + "-vectors/",
	"testifysec/judge/" + "judge-api",
	"pkg/" + "vulnevidence",
	"pkg/" + "vulnhash",
	"fix_touched" + "_files",
}

// TestRookeryCarriesNoPlatformData walks the rookery tree (every module
// cilock is built from) and fails on any non-test source or data file that
// carries a platform data marker, and on any directory named after a platform
// data package. Test files and Markdown are exempt: they may name the
// platform when they explain a fix.
func TestRookeryCarriesNoPlatformData(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "cilock", "go.mod")); err != nil {
		t.Fatalf("%s is not the rookery root: %v", root, err)
	}
	forbiddenDirs := map[string]bool{"vulnhash": true, "vulnevidence": true, "hashindex": true}
	scanned := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", ".lake", "site":
				return filepath.SkipDir
			}
			if forbiddenDirs[d.Name()] {
				t.Errorf("%s: a directory named after a platform data package", rel)
			}
			return nil
		}
		name := d.Name()
		if strings.HasSuffix(name, "_test.go") || strings.HasSuffix(name, ".md") || strings.Contains(rel, "testdata") {
			return nil
		}
		switch filepath.Ext(name) {
		case ".go", ".json", ".yaml", ".yml", ".tsv", ".csv", ".txt":
		default:
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		scanned++
		s := string(b)
		for _, m := range platformDataMarkers {
			if strings.Contains(s, m) {
				t.Errorf("%s carries %q: platform data or code does not belong in the open-source client", rel, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 100 {
		t.Fatalf("scanned only %d files under %s: the walk is not reading the rookery tree", scanned, root)
	}
}
