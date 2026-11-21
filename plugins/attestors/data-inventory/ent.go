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
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// The ent reader of slice 1 reads one shape and refuses the rest. A Go package
// directory that imports an ent package, or whose repository-relative path ends in
// ent/schema, is "in scope"; every non-test .go file in it is read (parsed and
// digested from the same bytes), each test file is named as not read, and the
// directory gets a Package entry. The reader signs the fields of a store only for a struct that
// embeds ent.Schema directly, with Fields() declared in the same file as the
// struct, whose body is a single returned literal. Anything else it meets in the
// directory is listed as unread in the package, never guessed at. The rules are
// in docs/design/planned/data-inventory-fail-closed.md.

const (
	modStorageKey   = "StorageKey"
	entImport       = "entgo.io/ent"
	entFieldImport  = "entgo.io/ent/schema/field"
	entFramework    = "ent"
	methodFields    = "Fields"
	methodIndexes   = "Indexes"
	methodMixin     = "Mixin"
	methodEdges     = "Edges"
	methodAnnotate  = "Annotations"
	entInScopeMagic = "entgo.io/ent"
)

// stdlibAllowed are the only standard-library imports a schema file may use.
var stdlibAllowed = map[string]bool{"time": true, "regexp": true, "errors": true, "fmt": true, "strings": true}

// unreadEffect says why an unread schema method matters. These methods are
// declared by real schemas; slice 1 does not read them, so the store lists them as unresolved.
var unreadEffect = map[string]string{
	methodMixin:    "mixins add fields and may set the table",
	methodEdges:    "edges add foreign-key columns and join tables",
	methodAnnotate: "annotations may set the table name",
}

// entType is what was learned about one struct type of a package.
type entType struct {
	decl       Location
	declCount  int
	fields     []Field
	unresolved []Unresolved
}

// entFile is one parsed Go file of a package directory.
type entFile struct {
	fset  *token.FileSet
	rel   string
	alias map[string]string // import path -> local name
}

// line is the physical line in the file: a //line directive (generated code)
// names a logical position in another file.
func (ef *entFile) line(n ast.Node) int { return ef.fset.PositionFor(n.Pos(), false).Line }

// goFile is a non-test Go file as read, with the bytes that were parsed.
type goFile struct {
	rel         string
	content     []byte
	file        *ast.File
	ef          *entFile
	parseFailed bool
	notRegular  bool // a symlink or other non-regular file: not read
	constrained bool
	importsEnt  bool
}

func newGoFile(rel string, content []byte) *goFile {
	g := &goFile{rel: rel, content: content, constrained: isConstrained(rel, content)}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, content, parser.SkipObjectResolution)
	if err != nil {
		g.parseFailed = true
		g.importsEnt = bytes.Contains(content, []byte(entInScopeMagic))
		return g
	}
	g.file = f
	g.ef = &entFile{fset: fset, rel: rel, alias: importAliases(f)}
	for p := range g.ef.alias {
		if p == entImport || strings.HasPrefix(p, entImport+"/") {
			g.importsEnt = true
		}
	}
	return g
}

func importAliases(f *ast.File) map[string]string {
	alias := map[string]string{}
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		name := path.Base(p)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		alias[p] = name
	}
	return alias
}

// embedsEntSchema reports whether e is ent.Schema.
func (ef *entFile) embedsEntSchema(e ast.Expr) bool {
	return isSel(e, ef.alias[entImport], "Schema")
}

// knownGOOSARCH are the file-name suffixes Go reads as a build constraint.
var knownGOOSARCH = map[string]bool{
	"aix": true, "android": true, "darwin": true, "dragonfly": true, "freebsd": true, "hurd": true, "illumos": true,
	"ios": true, "js": true, "linux": true, "nacl": true, "netbsd": true, "openbsd": true, "plan9": true, "solaris": true,
	"wasip1": true, "windows": true, "zos": true,
	"386": true, "amd64": true, "arm": true, "arm64": true, "loong64": true, "mips": true, "mipsle": true, "mips64": true,
	"mips64le": true, "ppc64": true, "ppc64le": true, "riscv64": true, "s390x": true, "wasm": true,
}

// buildLineRe matches a build directive on any line (not only the leading comment
// block), with any amount of space after // for the legacy form, and a byte order
// mark before it. Over-matching only lists more files as unread.
var buildLineRe = regexp.MustCompile(`(?m)^[\s\x{FEFF}]*//(go:build\b|[ \t]*\+build\b)`)

// isConstrained reports whether a file carries a build constraint: a //go:build
// or // +build line, or a name Go reads as a GOOS or GOARCH suffix. The name rule is
// go/build's goodOSArchFile: cut at the first dot, ignore everything before the first
// underscore, drop a trailing "test" element, then look at the last one or two. A
// "_test" before the extension is not a constraint ("audit_test.gen.go" is an
// ordinary file); only a name ending in "_test.go" is a test file, and those are not
// read at all.
func isConstrained(rel string, content []byte) bool {
	if buildLineRe.Match(content) {
		return true
	}
	name, _, _ := strings.Cut(path.Base(rel), ".")
	i := strings.IndexByte(name, '_')
	if i < 0 {
		return false
	}
	l := strings.Split(name[i:], "_")
	if n := len(l); n > 0 && l[n-1] == "test" {
		l = l[:n-1]
	}
	n := len(l)
	if n >= 2 && knownGOOSARCH[l[n-2]] && knownGOOSARCH[l[n-1]] {
		return true
	}
	return n >= 1 && knownGOOSARCH[l[n-1]]
}

func importAllowed(p string) bool {
	return p == entImport || strings.HasPrefix(p, entImport+"/") || stdlibAllowed[p]
}

// readEntDir reads every non-test Go file of one directory. It returns a nil
// package when no file imports an ent package (the directory is out of scope).
// The package lists nothing unread only when everything in it fits the allowlist: files
// without constraints, imports of ent and a few standard-library packages, and
// declarations that are only struct stores embedding ent.Schema with methods
// the reader reads. Anything else is a reason, never a guess.
//
//nolint:gocognit,gocyclo // one allowlist: each rule is a branch
func readEntDir(dir string, entSchemaDir bool, files []*goFile, testFiles []string) (*Package, []Store) {
	// The detector fires on any ent/schema directory, so one is in scope whether or
	// not a file imports ent: a schema that inherits everything from a shared base
	// would otherwise vanish from the inventory without an entry.
	schemaDir := entSchemaDir
	inScope := schemaDir
	for _, g := range files {
		inScope = inScope || g.importsEnt
	}
	if !inScope {
		return nil, nil
	}
	reasons := map[string]bool{}
	types := map[string]*entType{}
	methods := map[string]map[string][]string{} // receiver -> method -> files
	for _, g := range files {
		switch {
		case g.notRegular:
			reasons[g.rel+": the file is not a regular file (a symlink, say) and is not followed, so what it declares is unknown"] = true
			continue
		case g.parseFailed:
			reasons[g.rel+": the file does not parse, so what it declares is unknown"] = true
			continue
		}
		if g.constrained {
			reasons[g.rel+": the file is build-constrained, so which build's schema it belongs to is unknown"] = true
		}
		for p := range g.ef.alias {
			if !importAllowed(p) {
				reasons[g.rel+": imports "+p+", which is outside the reader's allowlist, so what it brings in is unknown"] = true
			}
		}
		for _, decl := range g.file.Decls {
			readDecl(g, decl, types, methods, reasons)
		}
	}
	byFile := map[string]*goFile{}
	for _, g := range files {
		byFile[g.rel] = g
	}
	for r, ms := range methods {
		if types[r] == nil {
			for m, fs := range ms {
				reasons[fs[0]+": method "+r+"."+m+" belongs to a type that is not a store the reader reads"] = true
			}
		}
	}
	var stores []Store
	for name, t := range types {
		if t.declCount > 1 {
			reasons[t.decl.Path+": type "+name+" is declared in more than one file"] = true
		}
		s := Store{ID: "ent:" + t.decl.Path + "#" + name, Framework: entFramework, Kind: "table", Name: name, Source: t.decl}
		readSchemaMethods(name, t, methods[name], byFile, &s, reasons)
		stores = append(stores, s)
	}
	if schemaDir && len(stores) == 0 {
		reasons[dir+": no ent schema store was read in a directory the detector treats as an ent schema directory"] = true
	}
	for _, tf := range testFiles {
		reasons[tf+": test file, not read"] = true
	}
	// An in-scope directory is always an entry, with an empty unread list when the
	// reader read everything it found (a blank import of ent, say, declares nothing).
	return &Package{Dir: dir, Unread: sortedKeys(reasons)}, stores
}

// readDecl takes one top-level declaration. The only declarations the reader
// follows are a struct whose single member is an embedded ent.Schema, and methods.
//
//nolint:gocognit,gocyclo // one allowlist: each rule is a branch
func readDecl(g *goFile, decl ast.Decl, types map[string]*entType, methods map[string]map[string][]string, reasons map[string]bool) {
	switch d := decl.(type) {
	case *ast.GenDecl:
		if d.Tok == token.IMPORT {
			return
		}
		for _, spec := range d.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				reasons[g.rel+": a "+d.Tok.String()+" declaration is not read, so what it changes is unknown"] = true
				continue
			}
			stt, isStruct := ts.Type.(*ast.StructType)
			if !isStruct || ts.Assign.IsValid() || ts.TypeParams != nil || len(stt.Fields.List) != 1 ||
				len(stt.Fields.List[0].Names) != 0 || !g.ef.embedsEntSchema(stt.Fields.List[0].Type) {
				reasons[g.rel+": type "+ts.Name.Name+" is not a struct embedding only ent.Schema, so the reader does not follow it"] = true
				continue
			}
			t := types[ts.Name.Name]
			if t == nil {
				t = &entType{}
				types[ts.Name.Name] = t
			}
			if loc := (Location{Path: g.rel, Line: g.ef.line(ts)}); t.declCount == 0 || loc.Path < t.decl.Path {
				t.decl = loc
			}
			t.declCount++
		}
	case *ast.FuncDecl:
		r := receiverName(d)
		if r == "" || d.Body == nil {
			reasons[g.rel+": func "+d.Name.Name+" is not a method of a named type with a body, so the reader does not follow it"] = true
			return
		}
		if methods[r] == nil {
			methods[r] = map[string][]string{}
		}
		methods[r][d.Name.Name] = append(methods[r][d.Name.Name], g.rel)
	}
}

// readSchemaMethods reads Fields() and checks Indexes(); Mixin, Edges and
// Annotations are recorded as unread; any other method is a reason.
//
//nolint:gocognit,gocyclo // one allowlist: each rule is a branch
func readSchemaMethods(name string, t *entType, ms map[string][]string, byFile map[string]*goFile, s *Store, reasons map[string]bool) {
	names := make([]string, 0, len(ms))
	for m := range ms {
		names = append(names, m)
	}
	sort.Strings(names)
	for _, m := range names {
		files := ms[m]
		slices.Sort(files)
		if len(files) > 1 {
			reasons[t.decl.Path+": "+name+"."+m+"() is declared in more than one file ("+strings.Join(files, ", ")+")"] = true
			s.Unresolved = append(s.Unresolved, Unresolved{Line: t.decl.Line, Reason: m + "() is declared in more than one file (" + strings.Join(files, ", ") + "); none is read"})
			continue
		}
		if files[0] != t.decl.Path {
			s.Unresolved = append(s.Unresolved, Unresolved{Line: t.decl.Line, Reason: m + "() is declared in " + files[0] + ", not in the file that declares " + name + "; it is not read"})
			reasons[files[0]+": "+name+"."+m+"() is declared outside the file that declares "+name] = true
			continue
		}
		switch m {
		case methodFields, methodIndexes:
			g := byFile[files[0]]
			ft := &entType{}
			for _, decl := range g.file.Decls {
				if d, ok := decl.(*ast.FuncDecl); ok && d.Body != nil && d.Name.Name == m && receiverName(d) == name {
					if m == methodFields {
						g.ef.readFields(ft, d)
					} else {
						ft.unresolved = append(ft.unresolved, g.ef.sliceOf("Indexes()", "indexes", "Index").check(d)...)
					}
				}
			}
			s.Fields = append(s.Fields, ft.fields...)
			s.Unresolved = append(s.Unresolved, ft.unresolved...)
			for _, u := range ft.unresolved {
				reasons[files[0]+":"+strconv.Itoa(u.Line)+": "+name+": "+u.Reason] = true
			}
		case methodMixin, methodEdges, methodAnnotate:
			s.Unresolved = append(s.Unresolved, Unresolved{Line: t.decl.Line, Reason: m + "() is declared in " + files[0] + " and is not read; " + unreadEffect[m]})
			reasons[files[0]+": "+name+"."+m+"() is not read; "+unreadEffect[m]] = true
		default:
			s.Unresolved = append(s.Unresolved, Unresolved{Line: t.decl.Line, Reason: m + "() is outside the methods the reader follows, so what it changes is unknown"})
			reasons[files[0]+": "+name+"."+m+"() is outside the methods the reader follows"] = true
		}
	}
	if len(ms[methodFields]) == 0 {
		s.Unresolved = append(s.Unresolved, Unresolved{Line: t.decl.Line, Reason: "no Fields() method of " + name + " was read, so its fields are unknown"})
		reasons[t.decl.Path+": "+name+" has no Fields() method the reader could read"] = true
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sliceBody reads the slice a Fields(), Mixin() or Annotations() body
// returns. The reader supports one shape and no other: a body that is a single
// `return` of a slice literal of the right element type. Everything else a Go
// body can do (a variable, a reassignment, append, copy, a branch, a helper
// call, a closure, a named result, a second statement) could change what the
// method returns without the reader seeing it, so the whole method is reported
// as unresolved and none of its elements is read. This is an allow-list: a
// construct nobody thought of is refused by default.
type sliceBody struct {
	method string              // "Fields()", "Mixin()" or "Annotations()"
	noun   string              // "fields", "mixins" or "table"
	elem   string              // "[]ent.Field", "[]ent.Mixin" or "[]schema.Annotation"
	isType func(ast.Expr) bool // the slice type the method must return and the literal must have
	line   func(ast.Node) int

	elems []ast.Expr
	unres []Unresolved
}

// check reports why d is not a zero-argument method returning a single literal.
func (b *sliceBody) check(d *ast.FuncDecl) []Unresolved {
	b.read(d)
	return b.unres
}

func (b *sliceBody) read(d *ast.FuncDecl) {
	if cl := b.singleLiteral(d); cl != nil {
		b.elems = cl.Elts
		return
	}
	b.unres = append(b.unres, Unresolved{Line: b.line(d.Body), Reason: b.method + " body is not a single return of a " + b.elem + " literal; the reader does not follow anything else, so its " + b.noun + " are unknown"})
}

// singleLiteral is the slice literal d returns, or nil when the body is
// anything but `return <literal>` (no named results either: a bare return
// would read them).
func (b *sliceBody) singleLiteral(d *ast.FuncDecl) *ast.CompositeLit {
	if d.Type.Params.NumFields() != 0 || d.Type.TypeParams != nil {
		return nil // ent calls these with no arguments: a method with parameters is not one
	}
	// Exactly one unnamed result of the slice type ent declares for the method:
	// Fields() any compiles but is not ent's Fields().
	if d.Type.Results == nil || len(d.Type.Results.List) != 1 || len(d.Type.Results.List[0].Names) != 0 || !b.isType(d.Type.Results.List[0].Type) {
		return nil
	}
	if d.Body == nil || len(d.Body.List) != 1 {
		return nil
	}
	rs, ok := d.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(rs.Results) != 1 {
		return nil
	}
	cl, ok := rs.Results[0].(*ast.CompositeLit)
	if !ok || !b.isType(cl.Type) {
		return nil
	}
	return cl
}

func (ef *entFile) sliceOf(method, noun, elemName string) *sliceBody {
	entPkg := ef.alias[entImport]
	return &sliceBody{
		method: method, noun: noun, elem: "[]ent." + elemName, line: ef.line,
		isType: func(e ast.Expr) bool {
			at, ok := e.(*ast.ArrayType)
			return ok && at.Len == nil && isSel(at.Elt, entPkg, elemName)
		},
	}
}

// readFields records every field.<Kind>("name")... chain a Fields() body
// builds; anything it cannot follow is recorded as unresolved.
func (ef *entFile) readFields(t *entType, d *ast.FuncDecl) {
	b := ef.sliceOf("Fields()", "fields", "Field")
	b.read(d)
	t.unresolved = append(t.unresolved, b.unres...)
	// A receiver named like the field package shadows it inside the body:
	// func (f Person) Fields() { return ...{f.String("x")} } calls the receiver's
	// method, not ent's constructor. Nothing of that body is read.
	if fp := ef.alias[entFieldImport]; fp != "" && receiverIdent(d) == fp {
		if len(b.elems) > 0 {
			t.unresolved = append(t.unresolved, Unresolved{Line: ef.line(d), Reason: "the receiver of Fields() is named " + fp + ", the name of the field package, so its calls are not ent's field constructors; none is read"})
		}
		return
	}
	for _, el := range b.elems {
		ef.addField(t, el)
	}
}

func (ef *entFile) addField(t *entType, el ast.Expr) {
	f, reason, notes := entFieldChain(el, ef.alias[entFieldImport])
	if reason != "" {
		t.unresolved = append(t.unresolved, Unresolved{Line: ef.line(el), Reason: reason})
		return
	}
	for _, n := range notes {
		t.unresolved = append(t.unresolved, Unresolved{Line: ef.line(el), Reason: "field " + f.Name + ": " + n})
	}
	f.Source = Location{Path: ef.rel, Line: ef.line(el)}
	t.fields = append(t.fields, f)
}

func isIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

// entFieldChain reads field.Kind("name").Mod(...)... into a Field, walking
// the chain from the last modifier back to the field.<Kind> constructor. A
// non-empty reason means the field could not be read at all; notes are facts
// about a field that was read but that the reader could not resolve.
func entFieldChain(e ast.Expr, fieldPkg string) (Field, string, []string) {
	var f Field
	var notes []string
	keySeen := false // the walk is last modifier first: the first StorageKey met is the one that takes effect
	for {
		call, ok := e.(*ast.CallExpr)
		if !ok {
			return f, "field is not a field.<Kind>(\"name\") call chain", nil
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return f, "field built by a helper call, not a field.<Kind>(\"name\") chain", nil
		}
		if isIdent(sel.X, fieldPkg) && fieldPkg != "" {
			f, reason := entFieldKind(f, sel.Sel.Name, call.Args)
			return f, reason, notes
		}
		if sel.Sel.Name == modStorageKey {
			if keySeen {
				e = sel.X
				continue
			}
			keySeen = true
		}
		if n := applyEntModifier(&f, sel.Sel.Name, call.Args); n != "" {
			notes = append(notes, n)
		}
		e = sel.X
	}
}

// entFieldKind finishes a chain at its field.<Kind>("name") constructor.
func entFieldKind(f Field, kind string, args []ast.Expr) (Field, string) {
	if !knownFieldKinds[kind] {
		return f, "field." + kind + " is not a field constructor the reader recognizes, so what it declares is unknown"
	}
	if len(args) == 0 {
		return f, "field." + kind + " has no name argument"
	}
	name, ok := stringLit(args[0])
	if !ok {
		return f, "field." + kind + " name is not a string literal"
	}
	if want := fieldKindArgs(kind); len(args) != want {
		return f, "field." + kind + " takes " + strconv.Itoa(want) + " arguments and has " + strconv.Itoa(len(args)) + ", so this call is not ent's field." + kind
	}
	f.Name, f.Type = name, strings.ToLower(kind)
	return f, ""
}

// knownFieldKinds and knownModifiers are the only ent field constructors and
// chain modifiers the reader recognizes. A misspelling (field.Strng) or a modifier
// the reader has not been taught is unresolved, never signed.
var knownFieldKinds = map[string]bool{
	"String": true, "Text": true, "Bytes": true, "Bool": true, "Int": true, "Int8": true, "Int16": true, "Int32": true,
	"Int64": true, "Uint": true, "Uint8": true, "Uint16": true, "Uint32": true, "Uint64": true, "Float": true,
	"Float32": true, "Time": true, "UUID": true, "Enum": true, "JSON": true, "Other": true,
}

// fieldKindArgs is how many arguments ent's constructor takes: the name, and for
// JSON, Other and UUID the Go type or value as well.
func fieldKindArgs(kind string) int {
	switch kind {
	case "JSON", "Other", "UUID":
		return 2
	}
	return 1
}

// oneArgModifiers take exactly one argument; Values takes at least one.
var oneArgModifiers = map[string]bool{
	"Default": true, "DefaultFunc": true, "UpdateDefault": true, "Comment": true, "MaxLen": true, "MinLen": true,
	"Min": true, "Max": true, "Match": true, "StructTag": true,
}

var noArgModifiers = map[string]bool{"Optional": true, "Nillable": true, "Unique": true, "Immutable": true, "NotEmpty": true, "Positive": true, "Negative": true}

var knownModifiers = map[string]bool{
	"Default": true, "DefaultFunc": true, "UpdateDefault": true, "Optional": true, "Nillable": true, "Unique": true,
	"Immutable": true, "Sensitive": true, modStorageKey: true, "NotEmpty": true, "Comment": true, "MaxLen": true,
	"MinLen": true, "Positive": true, "Negative": true, "Min": true, "Max": true, "Match": true, "Values": true,
	"StructTag": true,
}

// applyEntModifier records the chain modifiers the predicate carries and
// returns a note when one cannot be read.
func applyEntModifier(f *Field, name string, args []ast.Expr) string {
	switch name {
	case "Sensitive":
		if len(args) != 0 {
			return "Sensitive() takes no arguments, so this call is not ent's Sensitive()"
		}
		f.Sensitive = true
	case modStorageKey:
		if len(args) != 1 {
			return "StorageKey has no single argument"
		}
		s, ok := stringLit(args[0])
		if !ok {
			return "StorageKey is not a string literal: " + exprString(args[0])
		}
		f.Column = s
	default:
		if !knownModifiers[name] {
			return "modifier " + name + " is not one the reader recognizes, so what it changes is unknown"
		}
		if oneArgModifiers[name] && len(args) != 1 {
			return name + " takes one argument, so this call is not ent's " + name
		}
		if name == "Values" && len(args) == 0 {
			return "Values has no argument, so this call is not ent's Values"
		}
		if noArgModifiers[name] && len(args) != 0 {
			return name + "() takes no arguments, so this call is not ent's " + name + "()"
		}
	}
	return ""
}

// receiverIdent is the name given to the receiver, empty when it has none.
func receiverIdent(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) != 1 || len(d.Recv.List[0].Names) != 1 {
		return ""
	}
	return d.Recv.List[0].Names[0].Name
}

func receiverName(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) != 1 {
		return ""
	}
	t := d.Recv.List[0].Type
	for {
		if p, ok := t.(*ast.ParenExpr); ok {
			t = p.X
			continue
		}
		if s, ok := t.(*ast.StarExpr); ok {
			t = s.X
			continue
		}
		break
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func isSel(e ast.Expr, pkg, name string) bool {
	s, ok := e.(*ast.SelectorExpr)
	if !ok || pkg == "" {
		return false
	}
	id, ok := s.X.(*ast.Ident)
	return ok && id.Name == pkg && s.Sel.Name == name
}

func stringLit(e ast.Expr) (string, bool) {
	b, ok := e.(*ast.BasicLit)
	if !ok || b.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(b.Value)
	return s, err == nil
}

func exprString(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.CompositeLit:
		return exprString(x.Type) + "{}"
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return exprString(x.X) + "." + x.Sel.Name
	case *ast.CallExpr:
		return exprString(x.Fun) + "(...)"
	case *ast.UnaryExpr:
		return x.Op.String() + exprString(x.X)
	case *ast.IndexExpr:
		return exprString(x.X) + "[...]"
	case *ast.StarExpr:
		return "*" + exprString(x.X)
	case *ast.ParenExpr:
		return "(" + exprString(x.X) + ")"
	case *ast.SliceExpr:
		return exprString(x.X) + "[:]"
	}
	return "expression"
}
