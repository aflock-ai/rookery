// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package workspaceinit

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/version"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/pelletier/go-toml/v2"
)

// Names that recur across the detectors.
const (
	toolGo          = "go"
	toolNode        = "node"
	toolPython      = "python"
	toolRust        = "rust"
	asdfGo          = "golang"
	asdfNode        = "nodejs"
	fileGoMod       = "go.mod"
	fileGoWork      = "go.work"
	filePackageJSON = "package.json"
	fileToolVersion = ".tool-versions"
	keyToolchain    = "toolchain"
	keyEnginesNode  = "engines.node"
	pmNpm           = "npm"
	pmBun           = "bun"
	stepTest        = "test"
)

// maxFileBytes bounds every repository file read. These are version pins, a
// few hundred bytes; a megabyte file is not one.
const maxFileBytes = 256 << 10

// Status is what became of one detected pin.
type Status int

const (
	// Mapped: the pin maps to nixpkgs attributes and is in the toolchain.
	Mapped Status = iota
	// Unmapped: the pin could not be carried; nothing about it reaches the flake.
	Unmapped
	// Ignored: a lower-priority source named a different version than the
	// source that won.
	Ignored
)

// Finding is one line of the report: a pin the repository carries and what
// was done with it.
type Finding struct {
	Status    Status
	Tool      string // go, node, python, rust (or the asdf name for Ignored)
	Requested string // the version text as the repository wrote it
	File      string
	Key       string // the field inside File, when there are several
	Attrs     []string
	Reason    string
}

func (f Finding) source() string {
	if f.Key == "" {
		return f.File
	}
	return f.File + " " + f.Key
}

// String is the report line. The text comes from repository files, so it is
// already stripped of control characters.
func (f Finding) String() string {
	var b strings.Builder
	switch f.Status {
	case Mapped:
		fmt.Fprintf(&b, "%s %s (%s) -> %s", f.Tool, f.Requested, f.source(), strings.Join(f.Attrs, ", "))
		return b.String()
	case Unmapped:
		b.WriteString("could not map " + f.Tool)
	case Ignored:
		b.WriteString("ignored " + f.Tool)
	}
	if f.Requested != "" {
		b.WriteString(" " + f.Requested)
	}
	fmt.Fprintf(&b, " (%s)", f.source())
	if f.Reason != "" {
		b.WriteString(": " + f.Reason)
	}
	return b.String()
}

// Package is one entry of the generated buildEnv: a nixpkgs attribute and the
// one-line reason it is there.
type Package struct {
	Attr    string
	With    []string // python packages for Attr.withPackages, in the order given
	Comment string
}

// Step is a named argv in cilock.steps.
type Step struct {
	Name string
	Argv []string
}

// Plan is everything detected, in the order it is rendered.
type Plan struct {
	Findings []Finding
	Packages []Package
	Steps    []Step
}

// HasToolchain reports whether any pin mapped. A plan with none has nothing a
// workspace could run, and the command refuses to write it.
func (p Plan) HasToolchain() bool {
	for _, f := range p.Findings {
		if f.Status == Mapped {
			return true
		}
	}
	return false
}

// candidate is a version pin read from one place, before mapping.
type candidate struct {
	file, key, requested string
	extras               []string // further versions the file lists; only the first is used
	err                  error
}

type detector struct {
	fsys fs.FS
	pkg  *packageJSON
	perr error
	read bool
	// asdf entries for tools this package has no mapping for, in file order.
	otherTools []candidate
	// rust-toolchain components and targets: rustc and cargo come without them.
	rustExtras []string
}

type packageJSON struct {
	Engines struct {
		Node string `json:"node"`
	} `json:"engines"`
	Scripts        map[string]string `json:"scripts"`
	PackageManager string            `json:"packageManager"`
}

// toolSpec is one ecosystem: where its pin lives, how a pin maps, and what it
// adds to the plan once mapped.
type toolSpec struct {
	name      string
	asdfName  string
	dedicated func() *candidate
	mapper    func(req, file string) ([]string, string)
	build     func(*Plan, Finding)
}

// Detect reads the repository's pin files from fsys (its root) and returns
// the plan. It never fails: a file it cannot use becomes a finding.
func Detect(fsys fs.FS) Plan {
	d := &detector{fsys: fsys}
	asdf := d.toolVersions()
	var p Plan
	for _, t := range []toolSpec{
		{toolGo, asdfGo, d.goPin, mapGo, d.addGo},
		{toolNode, asdfNode, d.nodePin, mapNode, d.addNode},
		{toolPython, toolPython, d.pythonPin, mapPython, d.addPython},
		{toolRust, toolRust, d.rustPin, mapRust, d.addRust},
	} {
		d.resolve(&p, t, asdf[t.asdfName])
	}
	// Say which asdf pins the flake leaves out rather than dropping them.
	sort.SliceStable(d.otherTools, func(i, j int) bool { return d.otherTools[i].key < d.otherTools[j].key })
	for _, o := range d.otherTools {
		p.Findings = append(p.Findings, Finding{Status: Unmapped, Tool: clean(o.key), Requested: o.requested, File: o.file,
			Reason: "no mapping for this tool; add it to the flake by hand"})
	}
	addGit(&p)
	disambiguateSteps(&p)
	return p
}

// resolve turns one ecosystem's pins into findings and, when the pin maps,
// its packages and steps. a is the asdf pin for the same tool, or nil.
func (d *detector) resolve(p *Plan, t toolSpec, a *candidate) {
	c := t.dedicated()
	if c == nil {
		c, a = a, nil
	}
	if c == nil {
		return
	}
	c, a = preferAsdf(t, c, a)
	f := Finding{Tool: t.name, Requested: c.requested, File: c.file, Key: c.key}
	if c.err != nil {
		f.Status, f.Reason = Unmapped, clean(c.err.Error())
	} else if attrs, reason := t.mapper(c.requested, c.file); reason != "" {
		f.Status, f.Reason = Unmapped, reason
	} else {
		f.Status, f.Attrs = Mapped, attrs
	}
	p.Findings = append(p.Findings, f)
	if af, ok := asdfFinding(t, c, a, f); ok {
		p.Findings = append(p.Findings, af)
	}
	for _, x := range c.extras {
		p.Findings = append(p.Findings, Finding{Status: Ignored, Tool: t.name, Requested: x, File: c.file, Key: c.key,
			Reason: "only the first version in the file is used"})
	}
	if f.Status == Mapped {
		t.build(p, f)
	}
}

// preferAsdf lets an exact asdf pin outrank a file that only constrains.
// engines.node is a constraint, not a pin: an asdf version beside it is the
// version, and addNode checks it against the constraint ("system" and other
// non-versions leave the constraint in charge). go.mod's lines are floors: an
// exact asdf compiler that meets the floor is the compiler the developer
// uses, so it is the one mapped, and when the table cannot supply exactly it
// the result is "could not map", not the floor's neighbour. An asdf compiler
// below the floor is reported as ignored.
func preferAsdf(t toolSpec, c, a *candidate) (*candidate, *candidate) {
	if a == nil || a.err != nil {
		return c, a
	}
	switch {
	case t.name == toolNode && c.file == filePackageJSON:
		if _, ok := splitVersion(strings.TrimPrefix(a.requested, "v"), true); ok {
			return a, nil
		}
	case t.name == toolGo && isGoFloorFile(c.file):
		floor, fok := splitVersion(c.requested, false)
		pin, pok := splitVersion(a.requested, false)
		if fok && pok && satisfies(floor, pin, atLeast) {
			return a, nil
		}
	}
	return c, a
}

// asdfFinding reports an asdf pin the winning source did not honor. asdf
// names an exact version, and the winning file may name the same text yet be
// only a floor (go.mod), so the pin is held to what the toolchain can supply.
func asdfFinding(t toolSpec, c, a *candidate, f Finding) (Finding, bool) {
	if a == nil {
		return Finding{}, false
	}
	_, aReason := t.mapper(a.requested, a.file)
	differs := a.err != nil || a.requested != c.requested || aReason != ""
	if !differs || (f.Status == Unmapped && a.requested == c.requested) {
		return Finding{}, false
	}
	reason := fmt.Sprintf("%s pins %s %s", c.file, t.name, c.requested)
	if aReason != "" {
		reason += "; the exact asdf pin cannot be met: " + aReason
	}
	return Finding{Status: Ignored, Tool: t.asdfName, Requested: a.requested, File: a.file, Reason: reason}, true
}

func addGit(p *Plan) {
	p.Packages = append(p.Packages, Package{Attr: "git", Comment: "always present: checkouts and the go tool need it"})
}

// disambiguateSteps resolves the "<name>@<ecosystem>" proposals. A name that
// more than one ecosystem proposes becomes "<name>-<ecosystem>" for every one
// of them: two ecosystems each own a real "test", and choosing one silently
// would be a guess. Then the steps are sorted by name.
func disambiguateSteps(p *Plan) {
	count := map[string]int{}
	for _, s := range p.Steps {
		base, _, _ := strings.Cut(s.Name, "@")
		count[base]++
	}
	for i, s := range p.Steps {
		base, eco, _ := strings.Cut(s.Name, "@")
		p.Steps[i].Name = base
		if count[base] > 1 {
			p.Steps[i].Name = base + "-" + eco
		}
	}
	sort.SliceStable(p.Steps, func(i, j int) bool { return p.Steps[i].Name < p.Steps[j].Name })
}

func (d *detector) step(p *Plan, name, ecosystem string, argv ...string) {
	p.Steps = append(p.Steps, Step{Name: name + "@" + ecosystem, Argv: argv})
}

// ---- file access

func (d *detector) readFile(name string) ([]byte, error) {
	// Only a regular file is a pin. A symlink is refused even when it stays in
	// the repository: it could name a private file (.env) whose first line the
	// report would then print. A FIFO or device would block or never end.
	fi, err := fs.Lstat(d.fsys, name)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s is a symlink; a pin file must be a regular file", name)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	f, err := d.fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFileBytes {
		return nil, fmt.Errorf("%s is larger than %d KiB", name, maxFileBytes>>10)
	}
	return b, nil
}

func (d *detector) exists(name string) bool {
	_, err := fs.Stat(d.fsys, name)
	return err == nil
}

// text returns the file, or nil when it is absent. Any other failure is
// returned as the error of a candidate by the caller.
func (d *detector) text(name string) (string, bool, error) {
	b, err := d.readFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", true, err
	}
	return string(b), true, nil
}

func (d *detector) packageJSON() (*packageJSON, error) {
	if d.read {
		return d.pkg, d.perr
	}
	d.read = true
	b, err := d.readFile(filePackageJSON)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		d.perr = err
		return nil, err
	}
	var pj packageJSON
	if err := json.Unmarshal(b, &pj); err != nil {
		d.perr = fmt.Errorf("not usable package.json: %v", err)
		return nil, d.perr
	}
	d.pkg = &pj
	return d.pkg, nil
}

// ---- pin readers

func (d *detector) goPin() *candidate {
	if !d.exists(fileGoWork) {
		return d.goDirectives(fileGoMod, true)
	}
	work := d.goDirectives(fileGoWork, true) // nil: a go.work with no go or toolchain line
	// A go.work states a floor of its own, and the compiler must also meet
	// the floor of every module the workspace uses. A root go.mod the
	// workspace does not list is not part of it. A go.work whose use entries
	// cannot be read gives only its own floor; goTestTargets reports why.
	pin := work
	uses, ok := goWorkUses(d.goWorkText())
	if !ok || (work != nil && work.err != nil) {
		return pin
	}
	workGo := implicitWorkGo // a go.work with no go line is read as 1.18
	if w := d.goDirectives(fileGoWork, false); w != nil && w.err == nil {
		workGo = w.requested
	}
	for _, u := range uses {
		memberFile := path.Join(u, fileGoMod)
		if !d.exists(memberFile) {
			return &candidate{file: fileGoWork, err: fmt.Errorf("use %s has no go.mod (an uninitialized submodule?)", clean(u))}
		}
		member := d.goDirectives(memberFile, false) // nil: a module with no go line, which Go reads as 1.16
		if member == nil {
			continue
		}
		if stale := staleWorkspace(workGo, member); stale != nil {
			return stale
		}
		pin = maxGoPin(pin, member)
	}
	return pin
}

// staleWorkspace reports a go.work whose go line is below a member's: Go
// refuses such a workspace whatever compiler runs it, so no compiler is
// proposed until `go work sync` has raised it. Go orders 1.26 below 1.26.0,
// so the comparison is go/version's, not a numeric one.
func staleWorkspace(workGo string, member *candidate) *candidate {
	if workGo == "" || member.err != nil || !version.IsValid("go"+workGo) || !version.IsValid("go"+member.requested) {
		return nil
	}
	if version.Compare("go"+member.requested, "go"+workGo) <= 0 {
		return nil
	}
	return &candidate{file: fileGoWork, err: fmt.Errorf("go.work declares a go line below %s's go %s; run go work sync", member.file, member.requested)}
}

// goWorkText is go.work's text, or "" when it cannot be read.
func (d *detector) goWorkText() string {
	s, _, _ := d.text(fileGoWork)
	return s
}

// goDirectives reads the go and toolchain lines of go.mod or go.work: nil
// when the file is absent, a candidate with err when it is unreadable. A
// workspace member's toolchain line is only a suggestion (the workspace's own
// toolchain governs the run), so members are read with toolchain false.
func (d *detector) goDirectives(file string, toolchain bool) *candidate {
	s, found, err := d.text(file)
	if !found {
		return nil
	}
	if err != nil {
		return &candidate{file: file, err: err}
	}
	var goV, tcV string
	for _, line := range strings.Split(s, "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		switch f := strings.Fields(line); {
		case len(f) != 2:
		case f[0] == toolGo:
			goV = f[1]
		case f[0] == keyToolchain:
			tcV = f[1]
		}
	}
	if !toolchain {
		tcV = ""
	}
	return chooseGoPin(file, goV, tcV)
}

// maxGoPin returns the larger of two floors. A file that is unreadable or
// not a plain version is returned as it is, so it is reported.
func maxGoPin(a, b *candidate) *candidate {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	case a.err != nil:
		return a
	case b.err != nil:
		return b
	}
	aN, aOK := splitVersion(a.requested, false)
	bN, bOK := splitVersion(b.requested, false)
	switch {
	case !aOK:
		return a
	case !bOK:
		return b
	case satisfies(aN, bN, atLeast): // b >= a
		return b
	}
	return a
}

// chooseGoPin picks the compiler a go.mod asks for. Both lines are floors,
// and `go mod edit -go=` raises the go line without touching an older
// toolchain line, so the module needs the larger of the two. `default` and
// `local` name no version. A line that is not a plain version is returned as
// it is, so it is reported.
func chooseGoPin(file, goV, tcV string) *candidate {
	tc := strings.TrimPrefix(tcV, "go")
	if tc == "" || tcV == "default" || tcV == "local" {
		tc = ""
	}
	goPin := &candidate{file: file, key: toolGo, requested: clean(goV)}
	tcPin := &candidate{file: file, key: keyToolchain, requested: clean(tc)}
	tcN, tcOK := splitVersion(tc, false)
	goN, goOK := splitVersion(goV, false)
	switch {
	case tc == "" && goV == "":
		return nil
	case tc == "":
		return goPin
	case goV == "", goOK && !tcOK:
		return tcPin
	case !goOK:
		return goPin
	case satisfies(goN, tcN, atLeast): // toolchain >= go
		return tcPin
	}
	return goPin
}

func (d *detector) nodePin() *candidate {
	s, found, err := d.text(".nvmrc")
	if found {
		if err != nil {
			return &candidate{file: ".nvmrc", err: err}
		}
		first, extras := versionLines(s)
		return &candidate{file: ".nvmrc", requested: first, extras: extras}
	}
	pj, err := d.packageJSON()
	if err != nil {
		return &candidate{file: filePackageJSON, err: err}
	}
	if pj != nil && pj.Engines.Node != "" {
		return &candidate{file: filePackageJSON, key: keyEnginesNode, requested: clean(pj.Engines.Node)}
	}
	return nil
}

func (d *detector) pythonPin() *candidate {
	s, found, err := d.text(".python-version")
	if !found {
		return nil
	}
	if err != nil {
		return &candidate{file: ".python-version", err: err}
	}
	first, extras := versionLines(s)
	return &candidate{file: ".python-version", requested: first, extras: extras}
}

func (d *detector) rustPin() *candidate {
	// rustup reads the legacy rust-toolchain first when both files exist.
	for _, name := range []string{"rust-toolchain", "rust-toolchain.toml"} {
		s, found, err := d.text(name)
		if !found {
			continue
		}
		if err != nil {
			return &candidate{file: name, err: err}
		}
		var doc struct {
			Toolchain struct {
				Channel    string   `toml:"channel"`
				Components []string `toml:"components"`
				Targets    []string `toml:"targets"`
			} `toml:"toolchain"`
		}
		if err := toml.Unmarshal([]byte(s), &doc); err != nil {
			if name == "rust-toolchain" {
				// The legacy file may be just the channel on one line.
				return &candidate{file: name, requested: clean(firstLine(s))}
			}
			return &candidate{file: name, err: fmt.Errorf("not usable TOML: %v", err)}
		}
		if doc.Toolchain.Channel == "" {
			return &candidate{file: name, err: errors.New("no channel")}
		}
		for _, c := range append(append([]string{}, doc.Toolchain.Components...), doc.Toolchain.Targets...) {
			d.rustExtras = append(d.rustExtras, clean(c))
		}
		return &candidate{file: name, requested: clean(doc.Toolchain.Channel)}
	}
	return nil
}

// toolVersions reads asdf's .tool-versions: "<tool> <version> [fallbacks]".
func (d *detector) toolVersions() map[string]*candidate {
	out := map[string]*candidate{}
	s, found, err := d.text(fileToolVersion)
	if !found {
		return out
	}
	if err != nil {
		for _, n := range []string{asdfGo, asdfNode, toolPython, toolRust} {
			out[n] = &candidate{file: fileToolVersion, key: n, err: err}
		}
		return out
	}
	for _, line := range strings.Split(s, "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case asdfGo, asdfNode, toolPython, toolRust:
			if _, dup := out[f[0]]; !dup {
				extras := make([]string, 0, len(f)-2)
				for _, x := range f[2:] {
					extras = append(extras, clean(x))
				}
				out[f[0]] = &candidate{file: fileToolVersion, key: f[0], requested: clean(f[1]), extras: extras}
			}
		default:
			d.otherTools = append(d.otherTools, candidate{file: fileToolVersion, key: f[0], requested: clean(f[1])})
		}
	}
	return out
}

// ---- mapping: each returns the nixpkgs attributes, or a reason it cannot

// splitVersion reads "1", "1.26" or "1.26.4" (and, with wild, a trailing x
// or *) into numbers. Anything else, a release candidate or a suffix, is not
// a plain version.
func splitVersion(s string, wild bool) ([]int, bool) {
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 3 {
		return nil, false
	}
	var nums []int
	for i, p := range parts {
		if wild && i > 0 && (p == "x" || p == "X" || p == "*") {
			if i != len(parts)-1 {
				return nil, false
			}
			break
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p != strconv.Itoa(n) {
			return nil, false
		}
		nums = append(nums, n)
	}
	return nums, len(nums) > 0
}

func mapGo(req, file string) ([]string, string) {
	nums, ok := splitVersion(req, false)
	if !ok {
		return nil, "not a plain version"
	}
	// go.mod's lines are floors: the compiler may be newer. asdf's is exact.
	how := exactPin
	if isGoFloorFile(file) {
		how = atLeast
	}
	row, reason := lookup(goTable, nums, 2, how)
	if reason != "" {
		return nil, reason
	}
	return []string{row.attr}, ""
}

// mapNode reads .nvmrc and asdf pins as exact (a partial one is a prefix) and
// package.json engines.node as one version, a ^ or ~ range or an x range.
func mapNode(req, file string) ([]string, string) {
	v, how := strings.TrimPrefix(req, "v"), exactPin
	if file == filePackageJSON {
		switch {
		case strings.HasPrefix(v, "^"):
			v, how = v[1:], atLeast
		case strings.HasPrefix(v, "~"):
			v, how = v[1:], tildePin
		case strings.HasPrefix(v, "="):
			v = v[1:]
		}
		v = strings.TrimPrefix(v, "v")
	}
	nums, ok := splitVersion(v, true)
	if !ok {
		return nil, "not a plain version or a single ^, ~ or x range"
	}
	row, reason := lookup(nodeTable, nums, 1, how)
	if reason != "" {
		return nil, reason
	}
	return []string{row.attr}, ""
}

func mapPython(req, _ string) ([]string, string) {
	nums, ok := splitVersion(req, false)
	if !ok || nums[0] != 3 {
		return nil, "not a plain CPython 3.x version"
	}
	row, reason := lookup(pythonTable, nums, 2, exactPin)
	if reason != "" {
		return nil, reason
	}
	return []string{row.attr}, ""
}

func mapRust(req, _ string) ([]string, string) {
	if req == "stable" || req == rustVersion {
		return []string{"rustc", "cargo"}, ""
	}
	return nil, fmt.Sprintf("the pinned nixpkgs carries one Rust, %s, and the channel stable", rustVersion)
}

// ---- toolchain and steps per ecosystem

func (d *detector) addGo(p *Plan, f Finding) {
	p.Packages = append(p.Packages, Package{Attr: f.Attrs[0], Comment: fmt.Sprintf("go %s (%s)", f.Requested, f.source())})
	if targets := d.goTestTargets(p); len(targets) > 0 {
		d.step(p, stepTest, toolGo, append([]string{toolGo, stepTest}, targets...)...)
	}
}

// goTestTargets names what `go test` should cover from the repository root:
// the modules a go.work uses, else the root go.mod's module. A go pin from
// asdf alone, with neither file at the root, proposes no step.
func (d *detector) goTestTargets(p *Plan) []string {
	work, found, err := d.text(fileGoWork)
	if !found {
		if d.exists(fileGoMod) {
			return []string{"./..."}
		}
		return nil
	}
	uses, ok := goWorkUses(work)
	if err != nil || !ok {
		reason := "the use entries are not plain relative directories"
		if err != nil {
			reason = clean(err.Error())
		}
		p.Findings = append(p.Findings, Finding{Status: Unmapped, Tool: toolGo, File: fileGoWork, Reason: "test step skipped: " + reason})
		return nil
	}
	targets := make([]string, len(uses))
	for i, u := range uses {
		targets[i] = strings.TrimSuffix(u, "/") + "/..."
		if u == "." {
			targets[i] = "./..."
		}
	}
	return targets
}

// maxGoWorkUses bounds the modules one generated step names.
const maxGoWorkUses = 64

// implicitWorkGo is the go version Go gives a go.work that declares none.
const implicitWorkGo = "1.18"

var goWorkDir = regexp.MustCompile(`^\.(/[A-Za-z0-9_.-]+)*$`)

// goWorkUses reads the directories of go.work's use directives, in file
// order. ok is false when there are none, there are too many, or one is not a
// plain relative directory inside the repository (no "..", quotes or spaces),
// since the entries go into an argv.
func goWorkUses(s string) ([]string, bool) {
	uses, whole := scanGoWorkUses(s)
	if !whole || len(uses) == 0 || len(uses) > maxGoWorkUses {
		return nil, false
	}
	for _, u := range uses {
		if !goWorkDir.MatchString(u) || strings.Contains(u+"/", "/../") || strings.Contains(u+"/", "/./") {
			return nil, false
		}
	}
	return uses, true
}

// scanGoWorkUses collects the arguments of `use dir` lines and `use ( ... )`
// blocks, comments stripped. whole is false when any use line has a shape
// this reader does not take whole (a quoted path with a space splits into
// several fields), so a module is never dropped without a report.
func scanGoWorkUses(s string) (uses []string, whole bool) {
	sc := &useScanner{whole: true}
	for _, line := range strings.Split(s, "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		sc.line(strings.Fields(line))
	}
	return sc.uses, sc.whole && !sc.inBlock
}

type useScanner struct {
	uses    []string
	inBlock bool
	whole   bool
}

func (u *useScanner) line(f []string) {
	switch {
	case len(f) == 0:
	case u.inBlock:
		u.blockLine(f)
	case f[0] == "use" || strings.HasPrefix(f[0], "use("):
		u.useLine(f)
	}
}

func (u *useScanner) blockLine(f []string) {
	switch {
	case f[0] == ")":
		u.inBlock = false
	case len(f) == 1:
		u.uses = append(u.uses, f[0])
	default:
		u.whole = false
	}
}

func (u *useScanner) useLine(f []string) {
	switch {
	case len(f) == 1 && f[0] == "use(", len(f) == 2 && f[1] == "(":
		u.inBlock = true
	case len(f) == 2:
		u.uses = append(u.uses, f[1])
	default:
		u.whole = false
	}
}

func (d *detector) addNode(p *Plan, f Finding) {
	p.Packages = append(p.Packages, Package{Attr: f.Attrs[0], Comment: fmt.Sprintf("node %s (%s)", f.Requested, f.source())})
	pj, err := d.packageJSON()
	if err != nil {
		p.Findings = append(p.Findings, Finding{Status: Unmapped, Tool: toolNode, File: filePackageJSON,
			Reason: "test and lint steps skipped: " + clean(err.Error())})
		return
	}
	if pj == nil || !enginesAdmit(p, f, pj) {
		return
	}
	steps := nodeSteps(pj)
	if len(steps) == 0 || !d.npmOnly(p, pj) {
		return
	}
	for _, s := range steps {
		d.step(p, s.Name, toolNode, s.Argv...)
	}
}

// enginesAdmit holds the node chosen from another file to engines.node, the
// constraint on the node the scripts may run on. It reports a conflict, or a
// range it cannot read, and returns false so no steps are proposed.
func enginesAdmit(p *Plan, f Finding, pj *packageJSON) bool {
	if f.File == filePackageJSON || pj.Engines.Node == "" {
		return true
	}
	have := ""
	for _, row := range nodeTable {
		if row.attr == f.Attrs[0] {
			have = row.version
		}
	}
	finding := Finding{Status: Unmapped, Tool: toolNode, Requested: clean(pj.Engines.Node), File: filePackageJSON, Key: keyEnginesNode}
	switch ok, checked := engineAdmits(pj.Engines.Node, have); {
	case !checked:
		finding.Reason = "a range this package cannot read, so " + f.Attrs[0] + " " + have + " cannot be shown to meet it; test and lint steps skipped"
	case !ok:
		finding.Reason = fmt.Sprintf("does not admit %s %s, chosen from %s; test and lint steps skipped", f.Attrs[0], have, f.source())
	default:
		return true
	}
	p.Findings = append(p.Findings, finding)
	return false
}

// nodeSteps proposes the test and lint scripts a package.json declares.
func nodeSteps(pj *packageJSON) []Step {
	var steps []Step
	if t := strings.TrimSpace(pj.Scripts["test"]); t != "" && !strings.Contains(t, "no test specified") {
		steps = append(steps, Step{Name: stepTest, Argv: []string{pmNpm, stepTest}})
	}
	if strings.TrimSpace(pj.Scripts["lint"]) != "" {
		steps = append(steps, Step{Name: "lint", Argv: []string{pmNpm, "run", "lint"}})
	}
	return steps
}

// npmOnly reports whether the scripts would be run by npm. Only npm, which
// comes with node, is mapped. A repository that names another manager
// (packageManager field, lockfile, or an asdf pin) would have its scripts run
// by a different tool and at a version this package cannot choose, so no
// steps are proposed and the manager is reported.
func (d *detector) npmOnly(p *Plan, pj *packageJSON) bool {
	pm, ver, file := d.impliedManager()
	name, v, _ := strings.Cut(pj.PackageManager, "@")
	v, _, _ = strings.Cut(v, "+") // corepack's integrity suffix is not part of the version
	if name != "" {               // the explicit declaration outranks what the files imply
		pm, ver, file = name, v, filePackageJSON
	}
	finding := Finding{Status: Unmapped, Tool: clean(pm), Requested: clean(ver), File: file}
	switch {
	case pm == "":
		return true
	case pm != pmNpm:
		finding.Reason = "only npm is mapped; test and lint steps skipped"
	case ver != "":
		finding.Reason = "npm comes with node and its version cannot be chosen; test and lint steps skipped"
	default:
		return true
	}
	p.Findings = append(p.Findings, finding)
	return false
}

// impliedManager is the package manager the repository's files point at (a
// lockfile, else an asdf pin), the version asdf pins for npm, and the file
// that supplied the choice.
func (d *detector) impliedManager() (pm, ver, file string) {
	for _, lf := range []struct{ file, pm string }{{"pnpm-lock.yaml", "pnpm"}, {"yarn.lock", "yarn"}, {"bun.lock", pmBun}, {"bun.lockb", pmBun}, {"deno.lock", "deno"}} {
		if d.exists(lf.file) {
			return lf.pm, "", lf.file
		}
	}
	for _, lock := range []string{"package-lock.json", "npm-shrinkwrap.json"} {
		if d.exists(lock) {
			if v, ok := d.otherToolVersion(pmNpm); ok { // an asdf npm pin cannot be met
				return pmNpm, v, fileToolVersion
			}
			return pmNpm, "", lock
		}
	}
	for _, other := range []string{"pnpm", "yarn", pmBun, "deno", pmNpm} {
		if v, ok := d.otherToolVersion(other); ok {
			return other, v, fileToolVersion
		}
	}
	return "", "", ""
}

func (d *detector) addPython(p *Plan, f Finding) {
	pkg := Package{Attr: f.Attrs[0], Comment: fmt.Sprintf("python %s (%s)", f.Requested, f.source())}
	pytest := d.exists("pytest.ini") || d.exists("conftest.py")
	if s, ok, err := d.text("pyproject.toml"); ok && err == nil && strings.Contains(s, "[tool.pytest") {
		pytest = true
	}
	if pytest {
		// The step needs pytest in the interpreter's own environment. The
		// repository's other dependencies are not installed by the toolchain.
		pkg.With = []string{"pytest"}
		d.step(p, stepTest, toolPython, toolPython, "-m", "pytest")
	}
	p.Packages = append(p.Packages, pkg)
}

func (d *detector) addRust(p *Plan, f Finding) {
	p.Packages = append(p.Packages,
		Package{Attr: f.Attrs[0], Comment: fmt.Sprintf("rust %s (%s)", f.Requested, f.source())},
		Package{Attr: f.Attrs[1], Comment: "with rustc"})
	if len(d.rustExtras) > 0 {
		p.Findings = append(p.Findings, Finding{Status: Unmapped, Tool: "rust components and targets", Requested: strings.Join(d.rustExtras, ", "), File: f.File,
			Reason: "the toolchain has rustc and cargo only; add what the repository asks for by hand"})
	}
	if d.exists("Cargo.toml") {
		d.step(p, stepTest, toolRust, "cargo", stepTest)
	}
}

// ---- text hygiene

// versionLines returns the first version a pin file lists and the rest, with
// comments and blank lines dropped.
func versionLines(s string) (string, []string) {
	var all []string
	for _, l := range strings.Split(s, "\n") {
		if i := strings.Index(l, "#"); i >= 0 {
			l = l[:i]
		}
		if l = strings.TrimSpace(l); l != "" {
			all = append(all, clean(l))
		}
	}
	if len(all) == 0 {
		return "", nil
	}
	return all[0], all[1:]
}

func firstLine(s string) string {
	first, _ := versionLines(s)
	return first
}

// clean makes text read from a repository file safe to print and to put in a
// one-line comment: control characters become spaces, and it is capped.
func clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || !unicode.IsPrint(r) {
			r = ' '
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if rs := []rune(out); len(rs) > 80 {
		out = string(rs[:80]) + "..."
	}
	return out
}

// otherToolVersion returns the version .tool-versions pins for name, a tool
// this package has no mapping for.
func (d *detector) otherToolVersion(name string) (string, bool) {
	for _, o := range d.otherTools {
		if o.key == name {
			return o.requested, true
		}
	}
	return "", false
}

// engineAdmits reports whether the engines.node constraint admits the carried
// node version have. checked is false for a range it cannot read (||, a
// hyphen range, a < bound), which is never guessed at.
func engineAdmits(req, have string) (ok, checked bool) {
	h, hok := splitVersion(have, false)
	if !hok {
		return false, false
	}
	v, how, caret := strings.TrimPrefix(strings.TrimSpace(req), "v"), exactPin, false
	switch {
	case strings.HasPrefix(v, ">="):
		v, how = strings.TrimSpace(v[2:]), atLeast
	case strings.HasPrefix(v, "^"):
		v, how, caret = v[1:], atLeast, true
	case strings.HasPrefix(v, "~"):
		v, how = v[1:], tildePin
	case strings.HasPrefix(v, "="):
		v = v[1:]
	}
	v = strings.TrimPrefix(v, "v")
	nums, nok := splitVersion(v, true)
	if !nok {
		return false, false
	}
	if caret && nums[0] != h[0] {
		return false, true // a caret range stays inside one major
	}
	return satisfies(nums, h, how), true
}

// isGoFloorFile reports whether file is a go.mod or go.work, at the root or
// in a workspace module: their go and toolchain lines are floors.
func isGoFloorFile(file string) bool {
	b := path.Base(file)
	return b == fileGoMod || b == fileGoWork
}
