// jade:ring local

// Copyright 2026 The Aflock Authors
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

package datainventory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/attestation"
)

const header = `package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
)

`

// personSchema is the one shape slice 1 signs as complete: ent.Schema embedded
// directly, Fields() in the same file, a single returned literal.
const personSchema = header + `type Person struct{ ent.Schema }

func (Person) Fields() []ent.Field {
	return []ent.Field{
		field.String("email").Default(""),
		field.Text("api_token").Sensitive().StorageKey("tok"),
		field.Bool("is_admin"),
	}
}
`

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for p, body := range files {
		full := filepath.Join(dir, p)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o750))
		require.NoError(t, os.WriteFile(full, []byte(body), 0o600))
	}
	return dir
}

func attest(t *testing.T, dir string) *Attestor {
	t.Helper()
	ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(dir))
	require.NoError(t, err)
	a := New()
	require.NoError(t, a.Attest(ctx))
	return a
}

func storeNamed(t *testing.T, a *Attestor, name string) Store {
	t.Helper()
	for _, s := range a.Stores {
		if s.Name == name {
			return s
		}
	}
	require.Failf(t, "store not found", "no store %q in %+v", name, a.Stores)
	return Store{}
}

// requireUnread asserts the package lists an observation containing want. The
// predicate carries no complete or ok field: policy decides what unread means.
func requireUnread(t *testing.T, a *Attestor, want string) {
	t.Helper()
	require.Len(t, a.Packages, 1)
	p := a.Packages[0]
	assert.Contains(t, strings.Join(p.Unread, "\n"), want)
	assert.Equal(t, 1, a.Counts.PackagesWithUnread)
}

func TestSimpleSchemaIsReadWithItsFieldsAndNothingUnread(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go":  personSchema,
		"node_modules/x/ent.go": personSchema, // dependency tree: never read
		"ent/schema/x_test.go":  "package schema\nimport \"entgo.io/ent\"\nvar _ ent.Field\n",
		"other/types.go":        "package other\n\ntype T struct{ A int }\n",
	}))
	require.Len(t, a.Packages, 1)
	assert.Equal(t, Package{Dir: "ent/schema", Unread: []string{"ent/schema/x_test.go: test file, not read"}}, a.Packages[0])
	require.Len(t, a.Stores, 1)
	s := a.Stores[0]
	assert.Equal(t, "ent:ent/schema/person.go#Person", s.ID)
	assert.Equal(t, Location{Path: "ent/schema/person.go", Line: 8}, s.Source)
	assert.Empty(t, s.Unresolved)
	byName := map[string]Field{}
	for _, f := range s.Fields {
		byName[f.Name] = f
	}
	require.Len(t, byName, 3)
	assert.Equal(t, "string", byName["email"].Type)
	assert.True(t, byName["api_token"].Sensitive)
	assert.Equal(t, "tok", byName["api_token"].Column)
	assert.Equal(t, 13, byName["api_token"].Source.Line)
	assert.Equal(t, Counts{Stores: 1, Fields: 3, Packages: 1, PackagesWithUnread: 1}, a.Counts)
	require.Len(t, a.Sources, 1)
	assert.Equal(t, "ent/schema/person.go", a.Sources[0].Path)
}

// A package with nothing unread signs an empty list, and no verdict field exists to say more.
func TestCleanPackageHasNoUnreadAndNoVerdictField(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{"ent/schema/person.go": personSchema}))
	require.Len(t, a.Packages, 1)
	assert.Equal(t, Package{Dir: "ent/schema", Unread: []string{}}, a.Packages[0])
	b, err := json.Marshal(a)
	require.NoError(t, err)
	for _, k := range []string{"complete", "ok", "verdict", "status", "completeStores", "incompletePackages"} {
		assert.NotContains(t, string(b), `"`+k+`"`)
	}
}

func TestMixinsAreNotTheStoresAndAreNotRead(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/audit.go": "package schema\n\nimport \"entgo.io/ent/schema/mixin\"\n\ntype AuditMixin struct{ mixin.Schema }\n",
	}))
	assert.Empty(t, a.Stores)
	requireUnread(t, a, "type AuditMixin is not a struct embedding only ent.Schema")
}

func TestParseErrorMakesThePackageIncomplete(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go": personSchema,
		"ent/schema/broken.go": "package schema\nimport \"entgo.io/ent\"\nfunc (",
	}))
	requireUnread(t, a, "ent/schema/broken.go: the file does not parse")
	assert.Len(t, a.Sources, 2, "the unparsed file is still a digested source")
}

func TestBuildConstraintMakesThePackageIncomplete(t *testing.T) {
	for name, file := range map[string]string{
		"ent/schema/person_linux.go":         personSchema,
		"ent/schema/person_win.go":           "//go:build windows\n\n" + personSchema,
		"ent/schema/person_old.go":           "// +build windows\n\n" + personSchema,
		"ent/schema/audit_linux.gen.go":      personSchema,
		"ent/schema/audit_linux_test.gen.go": personSchema,                            // go/build drops a trailing _test, then reads linux
		"ent/schema/person_spaced.go":        "//  +build windows\n\n" + personSchema, // legacy form, two spaces
		"ent/schema/person_bom.go":           "\xef\xbb\xbf//go:build windows\n\n" + personSchema,
	} {
		t.Run(filepath.Base(name), func(t *testing.T) {
			a := attest(t, writeTree(t, map[string]string{name: file}))
			requireUnread(t, a, filepath.Base(name)+": the file is build-constrained")
		})
	}
}

func TestFieldsInAnotherFileThanTheTypeIsUnresolved(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go": header + "type Person struct{ ent.Schema }\n",
		"ent/schema/fields.go": header + "func (Person) Fields() []ent.Field { return []ent.Field{field.String(\"email\")} }\n",
	}))
	requireUnread(t, a, "Person.Fields() is declared outside the file that declares Person")
	s := storeNamed(t, a, "Person")
	assert.Empty(t, s.Fields, "fields read from a split declaration are not signed")
	require.Len(t, s.Unresolved, 1)
}

func TestFieldsInAFileWithNoEntImportIsUnresolved(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go": header + "type Person struct{ ent.Schema }\n",
		"ent/schema/helper.go": "package schema\n\nfunc (Person) Fields() []ent.Field { return helper() }\n",
	}))
	requireUnread(t, a, "ent/schema/helper.go: Person.Fields() is declared outside the file that declares Person")
}

func TestSchemaMethodDeclaredTwiceIsIncomplete(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go":     personSchema,
		"ent/schema/person_alt.go": header + "func (Person) Fields() []ent.Field { return []ent.Field{field.String(\"x\")} }\n",
	}))
	requireUnread(t, a, "Person.Fields() is declared in more than one file")
}

func TestTypeAliasOfASchemaIsIncomplete(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go": personSchema,
		"ent/schema/base.go":   header + "type Base = ent.Schema\n",
		"ent/schema/model.go":  "package schema\n\ntype Model = Person\n",
	}))
	requireUnread(t, a, "type Base is not a struct embedding only ent.Schema")
	assert.Contains(t, strings.Join(a.Packages[0].Unread, "\n"), "type Model is not a struct embedding only ent.Schema")
}

func TestAnyOtherTypeDeclarationIsOutsideTheAllowlist(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go": personSchema,
		"ent/schema/ids.go":    "package schema\n\ntype ID = string\n",
	}))
	requireUnread(t, a, "type ID is not a struct embedding only ent.Schema")
}

func TestSymlinkedGoFileIsIncomplete(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"ent/schema/person.go": personSchema,
		"elsewhere/edges.go":   "package schema\n\nfunc (Person) Edges() []int { return nil }\n",
	})
	require.NoError(t, os.Symlink(filepath.Join(dir, "elsewhere/edges.go"), filepath.Join(dir, "ent/schema/edges.go")))
	a := attest(t, dir)
	requireUnread(t, a, "ent/schema/edges.go: the file is not a regular file")
}

func TestGenericTypeIsIncomplete(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/s.go": header + "type S[T any] struct{ ent.Schema }\n\nfunc (S[T]) Edges() []ent.Edge { return nil }\n",
	}))
	requireUnread(t, a, "type S is not a struct embedding only ent.Schema")
}

func TestEmbeddingAnotherTypeIsIncomplete(t *testing.T) {
	for name, src := range map[string]string{
		"external": "package schema\n\nimport \"example.com/app/ent/common\"\n\ntype Customer struct{ common.Base }\n",
		"local":    "package schema\n\ntype Customer struct{ Person }\n",
		"pointer":  "package schema\n\ntype Customer struct{ *Person }\n",
	} {
		t.Run(name, func(t *testing.T) {
			a := attest(t, writeTree(t, map[string]string{
				"ent/schema/person.go":   personSchema,
				"ent/schema/customer.go": src,
			}))
			requireUnread(t, a, "ent/schema/customer.go: type Customer is not a struct embedding only ent.Schema")
		})
	}
}

func TestMixinEdgesAnnotationsAndConfigAreNotReadAndMakeThePackageIncomplete(t *testing.T) {
	for _, m := range []string{"Mixin", "Edges", "Annotations"} {
		t.Run(m, func(t *testing.T) {
			a := attest(t, writeTree(t, map[string]string{
				"ent/schema/person.go": personSchema + "\nfunc (Person) " + m + "() []ent.Field { return nil }\n",
			}))
			requireUnread(t, a, "Person."+m+"() is not read")
			s := storeNamed(t, a, "Person")
			require.Len(t, s.Unresolved, 1)
			assert.Contains(t, s.Unresolved[0].Reason, m+"() is declared in ent/schema/person.go and is not read")
			assert.Len(t, s.Fields, 3, "the fields that were read stay, but the store is not complete")
		})
	}
}

func TestMethodOutsideTheAllowlistIsIncomplete(t *testing.T) {
	for _, m := range []string{"Config", "Hooks", "Policy", "Interceptors"} {
		a := attest(t, writeTree(t, map[string]string{
			"ent/schema/person.go": personSchema + "\nfunc (Person) " + m + "() []ent.Field { return nil }\n",
		}))
		requireUnread(t, a, "Person."+m+"() is outside the methods the reader follows")
	}
}

func TestMethodWithParametersIsNotRead(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/helper.go": header + "type Helper struct{ ent.Schema }\n\nfunc (Helper) Fields(prefix string) []ent.Field { return []ent.Field{field.String(\"a\")} }\n",
	}))
	requireUnread(t, a, "Fields() body is not a single return")
	assert.Empty(t, a.Stores[0].Fields)
}

func TestImportsOutsideTheAllowlistAreIncomplete(t *testing.T) {
	for _, imp := range []string{"example.com/app/shared", "app/shared", "os", "C"} {
		a := attest(t, writeTree(t, map[string]string{
			"ent/schema/person.go": strings.Replace(personSchema, "\"entgo.io/ent/schema/field\"", "\"entgo.io/ent/schema/field\"\n\t_ \""+imp+"\"", 1),
		}))
		requireUnread(t, a, "imports "+imp+", which is outside the reader's allowlist")
	}
}

func TestMethodsInAnotherFileAreStillReported(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go": personSchema,
		"ent/schema/edges.go":  "package schema\n\nfunc (Person) Edges() []int { return nil }\n",
	}))
	requireUnread(t, a, "ent/schema/edges.go: Person.Edges() is declared outside the file that declares Person")
}

func TestFieldsBodyThatIsNotASingleLiteralIsUnresolved(t *testing.T) {
	for name, body := range map[string]string{
		"helper":   "return helper()",
		"variable": "f := []ent.Field{field.String(\"a\")}\n\treturn f",
		"append":   "return append([]ent.Field{field.String(\"a\")}, field.String(\"b\"))",
	} {
		t.Run(name, func(t *testing.T) {
			src := header + "type S struct{ ent.Schema }\n\nfunc (S) Fields() []ent.Field {\n\t" + body + "\n}\n"
			a := attest(t, writeTree(t, map[string]string{"ent/schema/s.go": src}))
			requireUnread(t, a, "Fields() body is not a single return")
			assert.Empty(t, a.Stores[0].Fields)
		})
	}
}

func TestUnreadableFieldIsUnresolvedAndTheStoreIsNotComplete(t *testing.T) {
	src := header + "type S struct{ ent.Schema }\n\nfunc (S) Fields() []ent.Field {\n\treturn []ent.Field{field.String(\"a\"), helperField(), field.String(name)}\n}\n"
	a := attest(t, writeTree(t, map[string]string{"ent/schema/s.go": src}))
	requireUnread(t, a, "field built by a helper call")
	s := a.Stores[0]
	assert.Len(t, s.Fields, 1)
	assert.Len(t, s.Unresolved, 2)
}

func TestSpellingsOfTheImports(t *testing.T) {
	src := "package schema\n\nimport (\n\tentgo `entgo.io/ent`\n\tf \"entgo.io/ent/schema/field\"\n)\n\ntype S struct{ entgo.Schema }\n\nfunc (S) Fields() []entgo.Field { return []entgo.Field{f.String(\"a\")} }\n"
	a := attest(t, writeTree(t, map[string]string{"ent/schema/s.go": src}))
	require.Len(t, a.Stores, 1)
	assert.Empty(t, a.Packages[0].Unread)
	assert.Len(t, a.Stores[0].Fields, 1)
}

func TestLocalTypesNamedLikeEntKindsAreNotSchemas(t *testing.T) {
	src := header + "type Schema struct{}\ntype S struct{ Schema }\n"
	a := attest(t, writeTree(t, map[string]string{"ent/schema/s.go": src}))
	assert.Empty(t, a.Stores)
	require.Len(t, a.Packages, 1)
	assert.NotEmpty(t, a.Packages[0].Unread, "the embed of a local type is not followed")
}

func TestLineDirectiveDoesNotMoveLocations(t *testing.T) {
	src := "package schema\n\nimport (\n\t\"entgo.io/ent\"\n\t\"entgo.io/ent/schema/field\"\n)\n\n//line other.tmpl:900\ntype S struct{ ent.Schema }\n\nfunc (S) Fields() []ent.Field { return []ent.Field{field.String(\"a\")} }\n"
	a := attest(t, writeTree(t, map[string]string{"ent/schema/s.go": src}))
	require.Len(t, a.Stores, 1)
	assert.Equal(t, 9, a.Stores[0].Source.Line)
	require.Len(t, a.Stores[0].Fields, 1)
	assert.Equal(t, 11, a.Stores[0].Fields[0].Source.Line)
}

func TestRepeatedStorageKeyTakesTheLastSetter(t *testing.T) {
	src := header + "type S struct{ ent.Schema }\n\nfunc (S) Fields() []ent.Field {\n\treturn []ent.Field{field.String(\"a\").StorageKey(\"first\").StorageKey(\"second\")}\n}\n"
	a := attest(t, writeTree(t, map[string]string{"ent/schema/s.go": src}))
	assert.Equal(t, "second", a.Stores[0].Fields[0].Column)
}

func TestTwoPackagesAreJudgedSeparately(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"a/ent/schema/person.go": personSchema,
		"b/ent/schema/person.go": personSchema + "\nfunc (Person) Edges() []ent.Edge { return nil }\n",
	}))
	require.Len(t, a.Packages, 2)
	assert.Empty(t, a.Packages[0].Unread)
	assert.NotEmpty(t, a.Packages[1].Unread)
	assert.Equal(t, 1, a.Counts.PackagesWithUnread)
	assert.Equal(t, 2, a.Counts.Stores)
}

func TestPredicateIsDeterministic(t *testing.T) {
	files := map[string]string{
		"ent/schema/person.go":   personSchema + "\nfunc (Person) Edges() []ent.Edge { return nil }\nfunc (Person) Mixin() []ent.Mixin { return nil }\n",
		"ent/schema/broken.go":   "package schema\nimport \"entgo.io/ent\"\nfunc (",
		"ent/schema/customer.go": "package schema\n\ntype Customer struct{ Person }\n",
		"ent/schema/alias.go":    "package schema\n\ntype M = Person\n",
	}
	var prev string
	for i := 0; i < 20; i++ {
		b, err := json.Marshal(attest(t, writeTree(t, files)))
		require.NoError(t, err)
		if prev != "" {
			require.Equal(t, prev, string(b))
		}
		prev = string(b)
	}
	a := attest(t, writeTree(t, files))
	reasons := a.Packages[0].Unread
	assert.IsIncreasing(t, reasons)
}

func TestEmptyTreeIsAnEmptyInventory(t *testing.T) {
	b, err := json.Marshal(attest(t, t.TempDir()))
	require.NoError(t, err)
	assert.JSONEq(t, `{"root":".","scopeBase":"working-directory","sources":[],"packages":[],"stores":[],"counts":{"stores":0,"fields":0,"packages":0,"packagesWithUnread":0}}`, string(b))
}

func TestWalkErrorFailsTheAttestor(t *testing.T) {
	ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(t.TempDir()))
	require.NoError(t, err)
	a := New()
	a.Root = "does-not-exist"
	assert.Error(t, a.Attest(ctx))
}

// A store's id must not depend on how far the search root was narrowed.
func TestSearchRootDoesNotChangeIDs(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"svc/ent/schema/person.go": personSchema,
		"elsewhere/readme.txt":     "not a schema",
	})
	whole := attest(t, dir)

	ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(dir))
	require.NoError(t, err)
	narrow := New()
	narrow.Root = "svc/ent"
	require.NoError(t, narrow.Attest(ctx))

	require.Len(t, whole.Stores, 1)
	require.Len(t, narrow.Stores, 1)
	assert.Equal(t, "ent:svc/ent/schema/person.go#Person", narrow.Stores[0].ID)
	assert.Equal(t, whole.Stores[0].ID, narrow.Stores[0].ID)
	assert.Equal(t, "svc/ent/schema", narrow.Packages[0].Dir)
}

func TestSubjectsAreOnePerStoreIncludingIncompleteOnes(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go": personSchema + "\nfunc (Person) Edges() []ent.Edge { return nil }\n",
	}))
	subs := a.Subjects()
	require.Len(t, subs, 1)
	assert.Contains(t, subs, "data-store:ent:ent/schema/person.go#Person")
}

// Round 1, critical 1: a store whose Fields() was not read is never complete, and
// a parenthesized receiver is still the same type.
func TestSchemaWithoutAReadableFieldsMethodIsNotComplete(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go": header + "type Person struct{ ent.Schema }\n",
	}))
	requireUnread(t, a, "has no Fields() method the reader could read")
	assert.NotEmpty(t, storeNamed(t, a, "Person").Unresolved)
}

func TestParenthesizedReceiverIsReadAsTheType(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go": header + "type Person struct{ ent.Schema }\n\nfunc (p (Person)) Fields() []ent.Field {\n\treturn []ent.Field{field.String(\"email\")}\n}\n",
	}))
	s := storeNamed(t, a, "Person")
	assert.Empty(t, a.Packages[0].Unread)
	assert.Len(t, s.Fields, 1)
}

// Round 1, critical 2: a defined type of a schema keeps its embedded ent.Schema.
func TestDefinedTypeOfASchemaIsIncomplete(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go": personSchema + "\ntype Audit Person\n\nfunc (Audit) Fields() []ent.Field { return nil }\n",
	}))
	requireUnread(t, a, "type Audit is not a struct embedding only ent.Schema")
}

// Round 1, critical 3: a symlink that is the directory's only ent import still
// brings the package into the inventory, as incomplete.
func TestSymlinkIsTheOnlyEntImport(t *testing.T) {
	dir := writeTree(t, map[string]string{"elsewhere/person.go": personSchema})
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "ent/schema"), 0o750))
	require.NoError(t, os.Symlink(filepath.Join(dir, "elsewhere/person.go"), filepath.Join(dir, "ent/schema/person.go")))
	a := attest(t, dir)
	require.Len(t, a.Packages, 2)
	var found bool
	for _, p := range a.Packages {
		if p.Dir == "ent/schema" {
			found = true
			assert.Contains(t, strings.Join(p.Unread, "\n"), "not a regular file")
		}
	}
	assert.True(t, found, "the symlink-only package must appear")
}

// Round 1 suggestion: the canonical fixture signs no store as complete.
func TestFixtureListsWhatItDoesNotRead(t *testing.T) {
	a := attest(t, filepath.Join("testdata", "fixtures", "ent-schema"))
	assert.Len(t, a.Stores, 4)
	assert.Equal(t, 1, a.Counts.PackagesWithUnread)
}

// Round 2, critical 1: a symlink is never opened, so its verdict cannot depend on
// what the target holds.
func TestSymlinkVerdictDoesNotDependOnTheTarget(t *testing.T) {
	for name, target := range map[string]string{"entTarget": personSchema, "plainTarget": "package schema\n", "missing": ""} {
		dir := writeTree(t, map[string]string{"elsewhere/x.go": target})
		if target == "" {
			require.NoError(t, os.Remove(filepath.Join(dir, "elsewhere/x.go")))
		}
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "ent/schema"), 0o750))
		require.NoError(t, os.Symlink(filepath.Join(dir, "elsewhere/x.go"), filepath.Join(dir, "ent/schema/person.go")))
		a := attest(t, dir)
		var inc bool
		for _, p := range a.Packages {
			if p.Dir == "ent/schema" && len(p.Unread) > 0 {
				inc = true
			}
		}
		assert.True(t, inc, name)
	}
}

// Round 2, critical 2: a defined type of an imported base type may embed ent.Schema.
func TestDefinedTypeOfAnImportedBaseIsIncomplete(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go": strings.Replace(personSchema, "\"entgo.io/ent/schema/field\"", "\"entgo.io/ent/schema/field\"\n\t\"example.com/app/shared\"", 1) +
			"\ntype Audit shared.Base\n\nfunc (Audit) Fields() []ent.Field { return nil }\n",
	}))
	requireUnread(t, a, "type Audit is not a struct embedding only ent.Schema")
}

// Round 2, critical 3: import "C" drops a file from a cgo-off build.
func TestCgoImportIsABuildConstraint(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/device.go": strings.Replace(personSchema, "\"entgo.io/ent/schema/field\"", "\"entgo.io/ent/schema/field\"\n\t\"C\"", 1),
	}))
	requireUnread(t, a, "imports C, which is outside the reader's allowlist")
}

// Round 2 suggestion: the store location is the declaration that embeds ent.Schema.
func TestStoreLocationIsTheDeclarationThatEmbedsTheSchema(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/a_other.go": "package schema\n\ntype Person struct{}\n",
		"ent/schema/person.go":  personSchema,
	}))
	assert.Equal(t, "ent/schema/person.go", storeNamed(t, a, "Person").Source.Path)
}

// Round 3, critical 1: a search root reached through a symlink is refused.
func TestSearchRootThroughASymlinkIsRefused(t *testing.T) {
	dir := writeTree(t, map[string]string{"outside/ent/schema/person.go": personSchema})
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "services"), 0o750))
	require.NoError(t, os.Symlink(filepath.Join(dir, "outside"), filepath.Join(dir, "services/api")))
	ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(dir))
	require.NoError(t, err)
	a := New()
	a.Root = "services/api/ent/schema"
	assert.Error(t, a.Attest(ctx))
}

// Round 3, critical 2: the import's local name differs from the package's declared name.
func TestDefinedTypeOfAMismatchedImportNameIsIncomplete(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go": strings.Replace(personSchema, "\"entgo.io/ent/schema/field\"", "\"entgo.io/ent/schema/field\"\n\t\"example.com/team/schemas/v2\"", 1) +
			"\ntype Audit schemas.Base\n\nfunc (Audit) Fields() []ent.Field { return nil }\n",
	}))
	requireUnread(t, a, "type Audit is not a struct embedding only ent.Schema")
}

// Round 3, critical 3: the go tool ignores files that begin with _ or .
func TestUnderscoreAndDotFilesAreNotPartOfThePackage(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go":  personSchema,
		"ent/schema/_draft.go":  strings.ReplaceAll(personSchema, "Person", "Draft"),
		"ent/schema/.hidden.go": strings.ReplaceAll(personSchema, "Person", "Hidden"),
	}))
	require.Len(t, a.Stores, 1)
	assert.Equal(t, "Person", a.Stores[0].Name)
	for _, s := range a.Sources {
		assert.NotContains(t, s.Path, "_draft")
	}
}

// Round 3 suggestion: a duplicate Fields() is unresolved on the store too.
func TestDuplicateFieldsIsUnresolvedOnTheStore(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go": personSchema,
		"ent/schema/more.go":   "package schema\n\nimport \"entgo.io/ent\"\n\nfunc (Person) Fields() []ent.Field { return nil }\n",
	}))
	assert.NotEmpty(t, storeNamed(t, a, "Person").Unresolved)
}

// Round 5, critical 1: Fields() any is not ent's Fields().
func TestFieldsWithTheWrongResultTypeIsNotRead(t *testing.T) {
	for name, sig := range map[string]string{"any": "any", "slice of any": "[]any", "named": "(r []ent.Field)", "two": "([]ent.Field, error)"} {
		t.Run(name, func(t *testing.T) {
			body := "return []ent.Field{field.String(\"a\")}"
			if name == "two" {
				body = "return []ent.Field{field.String(\"a\")}, nil"
			}
			src := header + "type S struct{ ent.Schema }\n\nfunc (S) Fields() " + sig + " {\n\t" + body + "\n}\n"
			a := attest(t, writeTree(t, map[string]string{"ent/schema/s.go": src}))
			requireUnread(t, a, "Fields() body is not a single return")
			assert.Empty(t, a.Stores[0].Fields)
		})
	}
}

// Round 5, critical 2: a byte order mark before the build line is still a constraint.
func TestBuildLineAfterAByteOrderMarkIsAConstraint(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/device.go": "\xef\xbb\xbf//go:build windows\n\n" + personSchema,
	}))
	requireUnread(t, a, "ent/schema/device.go: the file is build-constrained")
}

// Round 5 suggestion: a schema under a directory named build is read, not skipped.
func TestSchemaUnderABuildDirectoryIsRead(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{"services/build/ent/schema/person.go": personSchema}))
	require.Len(t, a.Packages, 1)
	assert.Equal(t, "services/build/ent/schema", a.Packages[0].Dir)
}

// Round 6, critical 1: an ent/schema directory is in scope without an ent import.
func TestSchemaDirThatInheritsEverythingFromABaseIsIncomplete(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/customer.go": "package schema\n\nimport \"example.com/app/ent/common\"\n\ntype Customer struct{ common.Base }\n",
	}))
	requireUnread(t, a, "type Customer is not a struct embedding only ent.Schema")
	assert.Empty(t, a.Stores)
}

func TestSchemaDirWithNoStoreIsIncomplete(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{"svc/ent/schema/helpers.go": "package schema\n\nfunc helper() {}\n"}))
	requireUnread(t, a, "no ent schema store was read")
}

// Round 6, critical 2: only recognized constructors and modifiers are signed.
func TestUnknownConstructorOrModifierIsUnresolved(t *testing.T) {
	for name, chain := range map[string]string{
		"typo constructor": "field.Strng(\"email\")",
		"unknown modifier": "field.String(\"email\").Frobnicate()",
		"annotations":      "field.String(\"email\").Annotations(nil)",
	} {
		t.Run(name, func(t *testing.T) {
			src := header + "type S struct{ ent.Schema }\n\nfunc (S) Fields() []ent.Field {\n\treturn []ent.Field{" + chain + "}\n}\n"
			a := attest(t, writeTree(t, map[string]string{"ent/schema/s.go": src}))
			require.Len(t, a.Stores, 1)
			assert.NotEmpty(t, a.Stores[0].Unresolved)
			assert.NotEmpty(t, a.Packages[0].Unread)
		})
	}
}

// Round 6 suggestion: a root outside the working directory is refused.
func TestSearchRootOutsideTheWorkingDirectoryIsRefused(t *testing.T) {
	ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(t.TempDir()))
	require.NoError(t, err)
	a := New()
	a.Root = t.TempDir()
	assert.Error(t, a.Attest(ctx))
}

// Round 7, critical 1: the verdict does not depend on the working directory.
func TestSchemaDirVerdictIsTheSameFromTheSchemaDirectory(t *testing.T) {
	tree := writeTree(t, map[string]string{
		"ent/schema/customer.go": "package schema\n\nimport \"example.com/app/ent/common\"\n\ntype Customer struct{ common.Base }\n",
	})
	require.NoError(t, os.MkdirAll(filepath.Join(tree, ".git"), 0o750))
	root := attest(t, tree)
	ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(filepath.Join(tree, "ent", "schema")))
	require.NoError(t, err)
	inner := New()
	require.NoError(t, inner.Attest(ctx))
	require.Len(t, root.Packages, 1)
	require.Len(t, inner.Packages, 1)
	assert.NotEmpty(t, root.Packages[0].Unread)
	assert.NotEmpty(t, inner.Packages[0].Unread)
}

// Round 7, critical 2: arguments that make a modifier something other than ent's are unresolved.
func TestModifierWithArgumentsThatEntDoesNotTakeIsUnresolved(t *testing.T) {
	for _, chain := range []string{"field.String(\"token\").Sensitive(false)", "field.String(\"a\").Optional(1)", "field.String(\"a\").Unique(true)"} {
		src := header + "type S struct{ ent.Schema }\n\nfunc (S) Fields() []ent.Field {\n\treturn []ent.Field{" + chain + "}\n}\n"
		a := attest(t, writeTree(t, map[string]string{"ent/schema/s.go": src}))
		assert.NotEmpty(t, a.Stores[0].Unresolved, chain)
		assert.False(t, a.Stores[0].Fields[0].Sensitive && strings.Contains(chain, "false"), chain)
	}
}

// Round 8, critical 1: the predicate must not depend on where the checkout sits.
// The same tree under /.../ent and under /.../app signs the same bytes, with only
// repository-relative paths in it.
func TestPredicateDoesNotDependOnTheCheckoutPath(t *testing.T) {
	files := map[string]string{
		"schema/helpers.go":    "package schema\n\nfunc helper() {}\n",
		"ent/schema/person.go": personSchema,
	}
	sign := func(parent string) []byte {
		root := filepath.Join(t.TempDir(), parent)
		require.NoError(t, os.MkdirAll(root, 0o750))
		for p, body := range files {
			full := filepath.Join(root, p)
			require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o750))
			require.NoError(t, os.WriteFile(full, []byte(body), 0o600))
		}
		b, err := json.Marshal(attest(t, root))
		require.NoError(t, err)
		return b
	}
	assert.JSONEq(t, string(sign("ent")), string(sign("app")))
	assert.JSONEq(t, string(sign("ent")), string(sign("workspace/ent/schema/x")))
}

// A schema directory is found by its repository-relative path, also when the
// working directory is nested inside the repository (the git root is the base of
// the scope test, so a run from inside ent/schema sees the same directory).
func TestSchemaDirIsRecognizedFromANestedWorkingDirectory(t *testing.T) {
	tree := writeTree(t, map[string]string{"ent/schema/helpers.go": "package schema\n\nfunc helper() {}\n"})
	require.NoError(t, os.MkdirAll(filepath.Join(tree, ".git"), 0o750))
	root := attest(t, tree)
	ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(filepath.Join(tree, "ent", "schema")))
	require.NoError(t, err)
	inner := New()
	require.NoError(t, inner.Attest(ctx))
	require.Len(t, root.Packages, 1)
	require.Len(t, inner.Packages, 1)
	assert.Contains(t, strings.Join(inner.Packages[0].Unread, "\n"), "no ent schema store was read")
	assert.Contains(t, strings.Join(root.Packages[0].Unread, "\n"), "no ent schema store was read")
	assert.Equal(t, "git", inner.ScopeBase)
	assert.Equal(t, "git", root.ScopeBase)
}

func TestScopeBaseWithoutAGitDirectoryIsTheWorkingDirectory(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{"ent/schema/person.go": personSchema}))
	assert.Equal(t, "working-directory", a.ScopeBase)
}

// Round 8, critical 2: a schema directory whose only Go file is a test file is
// recorded, not dropped.
func TestSchemaDirWithOnlyATestFileIsRecorded(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{"ent/schema/schema_test.go": "package schema\n"}))
	require.Len(t, a.Packages, 1)
	assert.Equal(t, "ent/schema", a.Packages[0].Dir)
	joined := strings.Join(a.Packages[0].Unread, "\n")
	assert.Contains(t, joined, "ent/schema/schema_test.go: test file, not read")
	assert.Contains(t, joined, "no ent schema store was read")
	assert.Empty(t, a.Stores)
}

// A test file beside a schema is listed too: what the reader skipped is visible.
func TestTestFilesOfAnInScopeDirectoryAreListed(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{
		"ent/schema/person.go":      personSchema,
		"ent/schema/person_test.go": "package schema\n",
	}))
	require.Len(t, a.Packages, 1)
	assert.Equal(t, []string{"ent/schema/person_test.go: test file, not read"}, a.Packages[0].Unread)
}

// Test files in a directory that is not in scope are not an observation.
func TestTestFilesOutsideAnyEntDirectoryAreNotListed(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{"pkg/x_test.go": "package pkg\n", "pkg/x.go": "package pkg\n"}))
	assert.Empty(t, a.Packages)
}

// Round 8 suggestion: arguments a recognized call requires are checked.
func TestRecognizedCallsWithMissingArgumentsAreUnresolved(t *testing.T) {
	for _, chain := range []string{
		"field.JSON(\"metadata\")",
		"field.Other(\"x\")",
		"field.UUID(\"id\")",
		"field.String(\"a\").Default()",
		"field.String(\"a\").MaxLen()",
		"field.Enum(\"e\").Values()",
		"field.String(\"a\", \"b\")",
	} {
		src := header + "type S struct{ ent.Schema }\n\nfunc (S) Fields() []ent.Field {\n\treturn []ent.Field{" + chain + "}\n}\n"
		a := attest(t, writeTree(t, map[string]string{"ent/schema/s.go": src}))
		require.Len(t, a.Stores, 1, chain)
		assert.NotEmpty(t, a.Packages[0].Unread, chain)
	}
	ok := header + "type S struct{ ent.Schema }\n\nfunc (S) Fields() []ent.Field {\n\treturn []ent.Field{field.JSON(\"m\", map[string]string{}), field.String(\"a\").Default(\"x\"), field.Enum(\"e\").Values(\"a\", \"b\")}\n}\n"
	a := attest(t, writeTree(t, map[string]string{"ent/schema/s.go": ok}))
	assert.Empty(t, a.Packages[0].Unread)
	assert.Empty(t, a.Stores[0].Unresolved)
}

// Round 1 suggestion: an ent/schema directory with no Go file at all (only a README)
// is still recorded.
func TestSchemaDirWithNoGoFileIsRecorded(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{"ent/schema/README.md": "schemas\n"}))
	require.Len(t, a.Packages, 1)
	assert.Equal(t, "ent/schema", a.Packages[0].Dir)
	assert.Contains(t, strings.Join(a.Packages[0].Unread, "\n"), "no ent schema store was read")
}

// Round 2, critical: a receiver named like the field package shadows it, so the
// calls in the body are the receiver's, not ent's.
func TestReceiverNamedLikeTheFieldPackageIsNotRead(t *testing.T) {
	src := "package schema\n\nimport (\n\t\"entgo.io/ent\"\n\tf \"entgo.io/ent/schema/field\"\n)\n\ntype Person struct{ ent.Schema }\n\nfunc (f Person) helper() {}\n\nfunc (f Person) Fields() []ent.Field {\n\treturn []ent.Field{f.String(\"email\")}\n}\n"
	a := attest(t, writeTree(t, map[string]string{"ent/schema/person.go": src}))
	s := storeNamed(t, a, "Person")
	assert.Empty(t, s.Fields)
	assert.Contains(t, strings.Join(a.Packages[0].Unread, "\n"), "the receiver of Fields() is named f")
}

// Round 2 suggestion: an archive unpacked inside an unrelated checkout can fix the
// scope base to the working directory, and the predicate says so.
func TestScopeBaseCanBeFixedToTheWorkingDirectory(t *testing.T) {
	tree := writeTree(t, map[string]string{"ent/schema/helpers.go": "package schema\n\nfunc helper() {}\n"})
	require.NoError(t, os.MkdirAll(filepath.Join(tree, ".git"), 0o750))
	ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(filepath.Join(tree, "ent")))
	require.NoError(t, err)
	auto := New()
	require.NoError(t, auto.Attest(ctx))
	assert.Equal(t, "git", auto.ScopeBase)
	assert.Len(t, auto.Packages, 1)
	fixed := New()
	fixed.scopeBase = scopeWorkdir
	require.NoError(t, fixed.Attest(ctx))
	assert.Equal(t, "working-directory", fixed.ScopeBase)
	assert.Empty(t, fixed.Packages, "relative to the working directory the schema directory is just schema/")
}

// Round 3, critical (reverse case): "audit_test.gen.go" is an ordinary Go file, as
// go/build reads it, so it is read and not listed as constrained.
func TestTestSuffixBeforeAnExtensionIsNotAConstraint(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{"ent/schema/audit_test.gen.go": personSchema}))
	require.Len(t, a.Stores, 1)
	assert.Empty(t, a.Packages[0].Unread)
}

// Round 3 suggestion: the signed root is the validated relative path, never a host path.
func TestRootIsSignedAsARelativePath(t *testing.T) {
	dir := writeTree(t, map[string]string{"svc/ent/schema/person.go": personSchema})
	ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(dir))
	require.NoError(t, err)
	a := New()
	a.Root = filepath.Join(dir, "svc", "ent")
	require.NoError(t, a.Attest(ctx))
	assert.Equal(t, "svc/ent", a.Root)
	b := New()
	require.NoError(t, b.Attest(ctx))
	assert.Equal(t, ".", b.Root)
}

// Round 4, critical: a Fields() declaration with no body beside one with a body is
// an unread declaration, not a panic.
func TestBodylessFieldsDeclarationDoesNotPanic(t *testing.T) {
	src := header + "type Person struct{ ent.Schema }\n\nfunc (Person) Fields() []ent.Field\n\nfunc (Person) Fields() []ent.Field {\n\treturn []ent.Field{field.String(\"email\")}\n}\n"
	a := attest(t, writeTree(t, map[string]string{"ent/schema/person.go": src}))
	assert.NotEmpty(t, a.Packages[0].Unread)
}

// Round 4 suggestion: two services of one repository scanned as separate working
// directories do not share store ids.
func TestStoreIDsNameTheRepositoryPathNotTheWorkingDirectory(t *testing.T) {
	tree := writeTree(t, map[string]string{
		"svc-a/ent/schema/user.go": personSchema,
		"svc-b/ent/schema/user.go": personSchema,
	})
	require.NoError(t, os.MkdirAll(filepath.Join(tree, ".git"), 0o750))
	ids := map[string]bool{}
	for _, svc := range []string{"svc-a", "svc-b"} {
		ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(filepath.Join(tree, svc)))
		require.NoError(t, err)
		a := New()
		require.NoError(t, a.Attest(ctx))
		require.Len(t, a.Stores, 1)
		ids[a.Stores[0].ID] = true
		assert.Equal(t, svc+"/ent/schema/user.go", a.Sources[0].Path)
		assert.Equal(t, svc, a.Root)
	}
	assert.Len(t, ids, 2)
}

// Round 5 suggestions: a second Attest of one instance scans the same directory, and a
// directory that imports ent but declares nothing is still an entry with its sources.
func TestAttestTwiceFromANestedWorkingDirectory(t *testing.T) {
	tree := writeTree(t, map[string]string{"svc/ent/schema/person.go": personSchema})
	require.NoError(t, os.MkdirAll(filepath.Join(tree, ".git"), 0o750))
	ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(filepath.Join(tree, "svc")))
	require.NoError(t, err)
	a := New()
	require.NoError(t, a.Attest(ctx))
	require.NoError(t, a.Attest(ctx))
	assert.Equal(t, "svc", a.Root)
	assert.Len(t, a.Stores, 1)
}

func TestBlankEntImportIsStillAPackageWithItsSource(t *testing.T) {
	a := attest(t, writeTree(t, map[string]string{"pkg/x.go": "package pkg\n\nimport _ \"entgo.io/ent\"\n"}))
	require.Len(t, a.Packages, 1)
	assert.Equal(t, "pkg", a.Packages[0].Dir)
	assert.Empty(t, a.Packages[0].Unread)
	require.Len(t, a.Sources, 1)
}
