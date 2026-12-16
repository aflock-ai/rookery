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

package testresults

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// v0.3 fixtures of judge docs/design/planned/test-results-suites-v02.md that
// need no directory binding: A1, the origins of A3-A6 and A11, A10, A13.

type stubGit struct {
	CommitHash    string `json:"commithash"`
	TreeHash      string `json:"treehash"`
	WorkdirPrefix string `json:"workdirprefix"`
}

func (s *stubGit) Attest(_ *attestation.AttestationContext) error { return nil }
func (s *stubGit) Name() string                                   { return "git" }
func (s *stubGit) Type() string                                   { return "https://aflock.ai/attestations/git/v0.1" }
func (s *stubGit) RunType() attestation.RunType                   { return attestation.PreMaterialRunType }
func (s *stubGit) Schema() *jsonschema.Schema                     { return &jsonschema.Schema{} }

type v03Case struct {
	root  string
	prods map[string]attestation.Product
	git   *stubGit
	list  []map[string]any
}

func newV03Case(t *testing.T) *v03Case {
	t.Helper()
	return &v03Case{root: t.TempDir(), prods: map[string]attestation.Product{},
		git: &stubGit{CommitHash: "c0ffee", TreeHash: "7ee"}}
}

func (c *v03Case) product(t *testing.T, rel, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(c.root, rel), []byte(content), 0o600))
	c.prods[rel] = attestation.Product{MimeType: "application/octet-stream", Digest: digestOf(t, []byte(content))}
}

// pkg adds one go list entry and returns it for the caller to adjust.
func (c *v03Case) pkg(importPath, dir string, mod map[string]any) map[string]any {
	e := map[string]any{"ImportPath": importPath, "Dir": filepath.Join(c.root, dir)}
	if mod != nil {
		e["Module"] = mod
	}
	c.list = append(c.list, e)
	return e
}

var mainMod = map[string]any{"Path": "example.com/app", "Main": true}

// run writes a JUnit report with one passing case per suite and the
// listing as products, then attests under v0.3.
func (c *v03Case) run(t *testing.T, suites ...string) (*Attestor, map[string]SuiteSource, error) {
	t.Helper()
	var l strings.Builder
	for _, e := range c.list {
		b, err := json.Marshal(e)
		require.NoError(t, err)
		l.Write(b)
	}
	c.product(t, "golist.json", l.String())
	return c.runListing(t, suites...)
}

// runListing attests under v0.3 with golist.json already a product.
func (c *v03Case) runListing(t *testing.T, suites ...string) (*Attestor, map[string]SuiteSource, error) {
	t.Helper()
	var junit strings.Builder
	junit.WriteString("<testsuites>")
	for _, s := range suites {
		fmt.Fprintf(&junit, `<testsuite name=%q><testcase name="T"/></testsuite>`, s)
	}
	junit.WriteString("</testsuites>")
	c.product(t, "report.xml", junit.String())
	att := New()
	att.v03, att.goList = true, "golist.json"
	return c.attest(t, att)
}

func (c *v03Case) attest(t *testing.T, att *Attestor) (*Attestor, map[string]SuiteSource, error) {
	t.Helper()
	var atts []attestation.Attestor
	if c.git != nil {
		atts = append(atts, c.git)
	}
	atts = append(atts, stubProducer{c.prods}, att)
	ctx, err := attestation.NewContext("test", atts, attestation.WithWorkingDir(c.root))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	for _, done := range ctx.CompletedAttestors() {
		if done.Attestor == att && done.Error != nil {
			return att, nil, done.Error
		}
	}
	out := map[string]SuiteSource{}
	for _, s := range att.Predicate.Suites {
		require.NotNil(t, s.Source, s.Name)
		out[s.Name] = *s.Source
	}
	return att, out, nil
}

// A1.
func TestV03OffLeavesV01AndV02Bodies(t *testing.T) {
	for _, v02 := range []bool{false, true} {
		b, err := json.Marshal(attestWith(t, "junit-failing.xml", v02))
		require.NoError(t, err)
		for _, key := range []string{`"source"`, `"checkout"`, `"goListFile"`, `"goListDigest"`} {
			assert.NotContains(t, string(b), key)
		}
	}
	c := newV03Case(t)
	c.product(t, "report.xml", `<testsuite name="p"><testcase name="T"/></testsuite>`)
	att := New()
	att.goList = "golist.json"
	_, _, err := c.attest(t, att)
	require.ErrorContains(t, err, "needs --attestor-test-results-v03")
}

func TestV03TypeSchemaAndFactory(t *testing.T) {
	c := newV03Case(t)
	c.pkg("example.com/app/lib", "lib", mainMod)
	att, got, err := c.run(t, "example.com/app/lib")
	require.NoError(t, err)
	assert.Equal(t, TypeV03, att.Type())
	assert.Equal(t, SuiteSource{Origin: OriginUnverified, ModulePath: "example.com/app", Reason: reasonUnverified}, got["example.com/app/lib"])
	assert.Equal(t, &Checkout{Commit: "c0ffee", Tree: "7ee"}, att.Predicate.Checkout)
	assert.Equal(t, "golist.json", att.Predicate.GoListFile)
	assert.Equal(t, c.prods["golist.json"].Digest, att.Predicate.GoListDigest)
	schema, err := json.Marshal(att.Schema())
	require.NoError(t, err)
	for _, key := range []string{`"source"`, `"checkout"`, `"goListFile"`} {
		assert.Contains(t, string(schema), key)
	}
	opts := map[string]bool{}
	for _, e := range attestation.RegistrationEntries() {
		if e.Name == Name {
			for _, o := range e.Options {
				opts[o.Name()] = true
			}
		}
	}
	assert.True(t, opts["v03"] && opts["go-list"], "--attestor-test-results-v03 and -go-list must be registered")
	f, ok := attestation.FactoryByType(TypeV03)
	require.True(t, ok, "a stored v0.3 envelope must decode")
	assert.Equal(t, Name, f().Name())
	for _, other := range []string{Type, TypeV02} {
		assert.NotContains(t, attestation.EquivalentTypes(other), TypeV03)
		assert.NotContains(t, attestation.EquivalentTypes(TypeV03), other)
	}
}

// A3-A6, A11: what the listing says is recorded, and nothing is judged.
func TestV03RecordsTheListing(t *testing.T) {
	c := newV03Case(t)
	// The round-3 case: app requires the released lib; go compiled the cached copy.
	c.pkg("example.com/lib", ".modcache/example.com/lib@v1.2.3", map[string]any{"Path": "example.com/lib", "Version": "v1.2.3"})
	c.pkg("strings", "go/src/strings", nil)["Standard"] = true
	c.pkg("example.com/twice", "lib", mainMod)
	c.pkg("example.com/twice", "lib", mainMod)
	c.pkg("example.com/split", "lib", mainMod)
	c.pkg("example.com/split", "other", mainMod)
	c.pkg("example.com/broken", "lib", mainMod)["Error"] = map[string]any{"Err": "no Go files"}
	// Test variants never make a name ambiguous; a test main is its own name.
	c.pkg("example.com/twice [example.com/twice.test]", "elsewhere", mainMod)
	c.pkg("example.com/twice", "elsewhere", mainMod)["ForTest"] = "example.com/twice"
	c.pkg("example.com/cmd.test", "cmd", mainMod)["Name"] = "main"

	_, got, err := c.run(t, "example.com/lib", "strings", "example.com/twice", "example.com/split",
		"example.com/broken", "example.com/none", "example.com/cmd.test")
	require.NoError(t, err)
	assert.Equal(t, SuiteSource{Origin: OriginUnverified, ModulePath: "example.com/lib", ModuleVersion: "v1.2.3",
		Reason: reasonUnverified}, got["example.com/lib"])
	assert.Equal(t, SuiteSource{Origin: OriginUnverified, Reason: reasonUnverified}, got["strings"])
	for name, origin := range map[string]string{
		"example.com/twice": OriginUnverified, "example.com/split": OriginAmbiguous, "example.com/broken": OriginError,
		"example.com/none": OriginUnlisted, "example.com/cmd.test": OriginUnverified,
	} {
		assert.Equal(t, origin, got[name].Origin, name)
		assert.Empty(t, got[name].Dir, name)
		assert.Empty(t, got[name].Digest, name)
	}
}

// A10, and v03 with no listing: every suite unlisted.
func TestV03ListingMustBeAProduct(t *testing.T) {
	c := newV03Case(t)
	c.product(t, "report.xml", `<testsuite name="p"><testcase name="T"/></testsuite>`)
	require.NoError(t, os.WriteFile(filepath.Join(c.root, "golist.json"), []byte(`{"ImportPath":"p"}`), 0o600))
	for _, name := range []string{"golist.json", "missing.json", "../golist.json"} {
		att := New()
		att.v03, att.goList = true, name
		_, _, err := c.attest(t, att)
		require.ErrorContains(t, err, "is not a product of this step", name)
	}
	c.product(t, "golist.json", "{")
	att := New()
	att.v03, att.goList = true, "golist.json"
	_, _, err := c.attest(t, att)
	require.ErrorContains(t, err, "decode go list output")

	att = New()
	att.v03 = true
	_, got, err := c.attest(t, att)
	require.NoError(t, err)
	assert.Equal(t, SuiteSource{Origin: OriginUnlisted}, got["p"])
}

// A13.
func TestV03CheckoutNeedsOneGitAttestorAtTheRoot(t *testing.T) {
	for name, git := range map[string]*stubGit{
		"none":         nil,
		"subdirectory": {CommitHash: "c0ffee", WorkdirPrefix: "sub"},
		"no commit":    {},
	} {
		t.Run(name, func(t *testing.T) {
			c := newV03Case(t)
			c.git = git
			c.pkg("example.com/app/lib", "lib", mainMod)
			att, _, err := c.run(t, "example.com/app/lib")
			require.NoError(t, err)
			assert.Nil(t, att.Predicate.Checkout)
		})
	}
}

// Real go list output (go1.27.5) with the checkout path replaced by @ROOT@.
// golist-checkout-under-vendor.json: go list -mod=mod ./... in a checkout
// whose own path ends in /vendor. golist-vendored-local-replace.json:
// go list -mod=vendor ./... example.com/v where go.mod replaces
// example.com/v with ./v and go mod vendor copied it to vendor/. Plus a
// plain main module. No suite in any of them is signed main or replace (or
// any other origin): 1a observes no directory (governor, 2026-12-16).
func TestV03SignsNoOriginForAnySuite(t *testing.T) {
	for fixture, names := range map[string][]string{
		"golist-checkout-under-vendor.json":  {"example.com/app", "example.com/app/lib"},
		"golist-vendored-local-replace.json": {"example.com/app/cmd", "example.com/v"},
		"plain main module":                  {"example.com/app/lib"},
	} {
		t.Run(fixture, func(t *testing.T) {
			c := newV03Case(t)
			c.root = filepath.Join(c.root, "workspace", "vendor")
			require.NoError(t, os.MkdirAll(c.root, 0o750))
			var got map[string]SuiteSource
			var err error
			if fixture == "plain main module" {
				c.pkg("example.com/app/lib", "lib", mainMod)
				_, got, err = c.run(t, names...)
			} else {
				root, merr := json.Marshal(c.root)
				require.NoError(t, merr)
				raw := strings.ReplaceAll(string(mustReadFile(t, filepath.Join("testdata", fixture))), "@ROOT@", strings.Trim(string(root), `"`))
				c.product(t, "golist.json", raw)
				_, got, err = c.runListing(t, names...)
			}
			require.NoError(t, err)
			for _, n := range names {
				assert.Equal(t, SuiteSource{Origin: OriginUnverified, ModulePath: got[n].ModulePath, ModuleVersion: got[n].ModuleVersion,
					Reason: reasonUnverified}, got[n], n)
				assert.NotEmpty(t, got[n].ModulePath, n)
				assert.NotContains(t, []string{"main", "replace", "external", "std"}, got[n].Origin, n)
			}
		})
	}
}
