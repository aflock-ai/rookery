// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package cli

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/aflock-ai/rookery/cilock/internal/options"
)

// docsEmptyPlatformURL matches an empty --platform-url in any spelling a
// reader could copy: an empty pair of double or single quotes after a space
// or "=", and a bare "--platform-url=".
var docsEmptyPlatformURL = regexp.MustCompile(`--platform-url(?:\s+(?:""|'')|=(?:""|''|\s|$))`)

// The published docs ask for offline with --offline, never with an empty
// --platform-url (#12072 §B). The two behave the same for run, sign and
// verify (options/run.go, sign.go and verify.go clear PlatformURL on
// --offline), but the empty string is opaque, and for login, whoami, use and
// doctor an empty URL falls back to the hosted default instead of meaning "no
// platform". A reader who learns the empty-string idiom on one page carries it
// to a command where it does the opposite.
//
// The rookery README and the two references it links (docs/signers.md,
// docs/configuration.md) are read as much as the site: GitHub renders them on
// the repository front page. They are held to the same rule. The rest of docs/
// is engineering notes and generated catalogs, not reader recipes.
// cilock/README.md still teaches the empty string and is not read here yet:
// editing it selects the commandrun suite, whose linux merge-queue run fails
// on main today (TestOpenWhoseDescriptorASiblingCanReplaceIsUnproven).
func TestPublishedDocsSpellOfflineAsTheFlag(t *testing.T) {
	var hits []string
	for _, root := range []string{"../../site/docs", "../../docs/signers.md", "../../docs/configuration.md", "../../README.md"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || (filepath.Ext(path) != ".md" && filepath.Ext(path) != ".mdx") {
				return nil
			}
			b, err := os.ReadFile(path) //nolint:gosec // walking the repository's own docs tree
			if err != nil {
				return err
			}
			for i, line := range strings.Split(string(b), "\n") {
				if docsEmptyPlatformURL.MatchString(line) {
					rel, _ := filepath.Rel("../..", path) // relative to the rookery root
					hits = append(hits, fmt.Sprintf("%s:%d", rel, i+1))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	if len(hits) > 0 {
		t.Fatalf("%d published doc line(s) spell offline as an empty --platform-url; use --offline:\n  %s",
			len(hits), strings.Join(hits, "\n  "))
	}
}

func TestDocsEmptyPlatformURLMatchesEverySpelling(t *testing.T) {
	for _, s := range []string{`--platform-url ""`, `--platform-url ''`, `--platform-url=""`, `--platform-url=''`, `x --platform-url= -k k`, `--platform-url=`} {
		if !docsEmptyPlatformURL.MatchString(s) {
			t.Errorf("not matched: %s", s)
		}
	}
	for _, s := range []string{`--platform-url "$PLATFORM"`, `--platform-url https://p.example`, `--platform-url=https://p.example`, `--offline`} {
		if docsEmptyPlatformURL.MatchString(s) {
			t.Errorf("matched a non-empty or offline spelling: %s", s)
		}
	}
}

// The CLI's own help is documentation too, and the one an agent reads first:
// a recorded Claude Code session copied `--platform-url ""` straight out of
// `cilock run --help`. Every command's long help, examples and flag usage, and
// the errors that tell the reader how to go offline, must recommend --offline.
// The only place the empty spelling may appear is where --offline says what it
// is an alias for.
func TestCLIHelpSpellsOfflineAsTheFlag(t *testing.T) {
	alias := regexp.MustCompile(`alias for --platform-url ""`)
	check := func(where, text string) {
		t.Helper()
		if docsEmptyPlatformURL.MatchString(alias.ReplaceAllString(text, "")) {
			t.Errorf("%s recommends an empty --platform-url; recommend --offline", where)
		}
	}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		check("`"+c.CommandPath()+"` long help", c.Long)
		check("`"+c.CommandPath()+"` examples", c.Example)
		c.Flags().VisitAll(func(f *pflag.Flag) {
			check("`"+c.CommandPath()+" --"+f.Name+"` usage", f.Usage)
		})
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(New())
	check("the signer-count error", onlyOneSignerError().Error())
	_, err := resolveBoundPolicyRef(context.Background(), &options.VerifyOptions{})
	if err == nil {
		t.Fatal("resolveBoundPolicyRef with no platform returned no error")
	}
	check("the no-policy error", err.Error())
}
