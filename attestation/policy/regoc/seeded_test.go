// jade:ring local

package regoc

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

var pkgLine = regexp.MustCompile(`(?m)^package\s+([A-Za-z0-9_.]+)`)

func loadSeeded(t testing.TB) map[string]Module {
	files, _ := filepath.Glob("testdata/seeded/*.rego")
	out := map[string]Module{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(f)] = Module{Name: filepath.Base(f), Source: string(b)}
	}
	return out
}

func pkgOf(src string) string { return pkgLine.FindStringSubmatch(src)[1] }

// TestSeededSurvey pins the inventory: the seeded fixtures must exist, every one
// must compile under restricted capabilities, and the supported count must not
// fall. A regression that breaks compilation or support fails here instead of
// logging quietly.
func TestSeededSurvey(t *testing.T) {
	mods := loadSeeded(t)
	if len(mods) < minSeededFixtures {
		t.Fatalf("found %d seeded fixtures, want at least %d", len(mods), minSeededFixtures)
	}
	supported := 0
	for name, m := range mods {
		p, err := Compile(context.Background(), []Module{m}, []Entrypoint{{Package: pkgOf(m.Source), Rule: "deny"}}, nil)
		if err != nil {
			t.Errorf("%-40s does not compile: %v", name, err)
			continue
		}
		t.Logf("%-40s supported=%v %s", name, p.Supports(), p.Why())
		if p.Supports() {
			supported++
		}
	}
	if supported < minSeededSupported {
		t.Errorf("%d seeded fixtures supported, want at least %d", supported, minSeededSupported)
	}
}

const (
	minSeededFixtures  = 19
	minSeededSupported = 19
)
