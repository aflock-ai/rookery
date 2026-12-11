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

// Package cidiscover reads the checks a repository's CI already runs and
// transposes each into a Pushgate policy step (stages 1 to 4 of
// docs/design/planned/pushgate-policy-discovery.md). It reads the working
// tree only, through an os.Root, and never touches the network: catalog
// matching runs offline with network probes off.
package cidiscover

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/aflock-ai/rookery/attestation/detection"
)

// Goal ids, runner names and the tools discovery recommends by name.
const (
	goalTests   = "tests"
	goalSecrets = "secrets"
	goalQuality = "quality"
	goalSBOM    = "sbom"

	runnerMake = "make"
	runnerNPM  = "npm"
	targetTest = "test"

	langJS   = "javascript"
	langPy   = "python"
	toolSyft = "syft"

	// attCommandRun is the short name of the command-run attestor.
	attCommandRun = "command-run"

	// attTestResults and attSARIF are the short names of the report attestors.
	attTestResults = "test-results"
	attSARIF       = "sarif"

	// The tools discovery recommends for a goal, by the name a person knows.
	toolGotestsum   = "gotestsum"
	toolJest        = "jest"
	toolPytest      = "pytest"
	toolStaticcheck = "staticcheck"
	toolBiome       = "biome"
	toolRuff        = "ruff"
)

// ModeWarn is the only mode discovery proposes: a transposed or suggested
// step never starts in Block (design, Decided 2).
const ModeWarn = "warn"

// Functionary values: who may produce a step's evidence.
const (
	FunctionaryCI        = "ci"          // needs an input only CI has, or one discovery could not classify
	FunctionaryCIOrAgent = "ci-or-agent" // CI or an enrolled agent
)

// Report is everything discovery found and what each became.
type Report struct {
	// Language is the repository's main language from its root manifests,
	// "" when none is known: the recommendations follow it.
	Language    string        `json:"language,omitempty"`
	Steps       []Step        `json:"steps"`
	Baseline    []Baseline    `json:"baseline"`
	Goals       []Goal        `json:"goals"`
	Standalone  []Target      `json:"standalone_targets"`
	Actions     []Action      `json:"actions_not_transposed"`
	NotPlaced   []NotPlaced   `json:"not_placed"`
	Delegated   []Delegated   `json:"delegated_not_read"`
	Unsupported []Unsupported `json:"unsupported_ci"`
}

// Step is one transposed check. Two steps differ when their argv, working
// directory, environment or matrix variant differ: evidence from one never
// satisfies the other (design, Decided 8).
type Step struct {
	Name        string            `json:"name"`
	Source      string            `json:"source"` // file:line
	Argv        []string          `json:"argv,omitempty"`
	Uses        string            `json:"uses,omitempty"`      // a catalog-known action step
	With        map[string]string `json:"with,omitempty"`      // the action's inputs: part of what it checks
	Condition   string            `json:"condition,omitempty"` // a job or step if: the check may not run
	Dir         string            `json:"working_directory"`
	Env         map[string]string `json:"env,omitempty"`
	Matrix      map[string]string `json:"matrix,omitempty"`
	Tool        string            `json:"tool"`
	Category    string            `json:"category"`
	Goal        string            `json:"goal,omitempty"`
	Attestors   []string          `json:"attestors"`
	Functionary string            `json:"functionary"`
	CIOnly      []string          `json:"ci_only_inputs,omitempty"`
	Unknown     []string          `json:"unclassified_inputs,omitempty"`
	Mode        string            `json:"mode"`
}

// Baseline is one check every new connection gets.
type Baseline struct {
	Preset string `json:"preset"`
	Mode   string `json:"mode"`
	Cite   string `json:"cite"`
}

// Goal is one onboarding goal and how the draft meets it, or the one
// question that would.
type Goal struct {
	ID          string `json:"id"`
	Standard    string `json:"standard"`             // why the goal is asked, from a published standard
	CoveredBy   string `json:"covered_by,omitempty"` // a step name or baseline preset
	Declined    bool   `json:"declined,omitempty"`
	Question    string `json:"question,omitempty"`
	Recommended string `json:"recommended,omitempty"` // a catalog tool, or a standalone target's command
	// CoverageUnknown: CI delegates to workflows or includes discovery did not
	// read, so one of them may already check this goal.
	CoverageUnknown bool   `json:"coverage_unknown,omitempty"`
	Source          string `json:"source,omitempty"` // file:line of a recommended standalone target
}

// Target is a Makefile target or package script named like a check that no
// CI file calls: offered as a gap answer, never transposed silently.
type Target struct {
	Command string `json:"command"`
	Source  string `json:"source"`
	Goal    string `json:"goal,omitempty"`
}

// Action is a `uses:` step the catalog does not know: it runs in CI and the
// draft leaves it out.
type Action struct {
	Uses   string `json:"uses"`
	Source string `json:"source"`
}

// NotPlaced is a command found and not transposed, with the reason.
type NotPlaced struct {
	Source string `json:"source"`
	Text   string `json:"text"`
	Reason string `json:"reason"`
}

// Delegated is a reference discovery did not follow (a reusable workflow, a
// GitLab include or extends): its checks are unknown, not missing.
type Delegated struct {
	Ref    string `json:"ref"`
	Source string `json:"source"`
	Reason string `json:"reason"`
}

// Unsupported is a CI configuration found and not read.
type Unsupported struct {
	File   string `json:"file"`
	System string `json:"system"`
}

// Options tune one discovery run.
type Options struct {
	// Registry is the detection catalog commands are matched against
	// (default detection.Default()).
	Registry *detection.Registry
	// Declined goal ids are not asked again (design stage 4).
	Declined []string
}

// maxFileBytes bounds every file discovery reads.
const maxFileBytes = 1 << 20

// Discover reads the working tree at root.
func Discover(root string, o Options) (*Report, error) {
	if o.Registry == nil {
		o.Registry = detection.Default()
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }() // read-only: a close error loses nothing
	d := &discovery{root: r, rootPath: root, reg: o.Registry, rep: &Report{}, names: map[string]int{}}
	if err := d.github(); err != nil {
		return nil, err
	}
	if err := d.gitlab(); err != nil {
		return nil, err
	}
	if err := d.local(); err != nil {
		return nil, err
	}
	d.unsupported()
	d.rep.Baseline = baseline()
	d.rep.Language = d.language()
	d.goals(o.Declined)
	d.normalize()
	return d.rep, nil
}

type discovery struct {
	root     *os.Root
	rootPath string
	reg      *detection.Registry
	rep      *Report
	names    map[string]int
	invoked  map[string]bool // root make/package targets CI calls, "make test" / "npm test"
	listed   map[string]map[string]bool
}

// exists reports whether name is in the tree under exactly that spelling: on
// a case-insensitive filesystem "makefile" opens "Makefile", and the report
// must name the file that is really there.
func (d *discovery) exists(name string) bool {
	dir, base := path.Split(name)
	dir = strings.TrimSuffix(dir, "/")
	if dir == "" {
		dir = "."
	}
	if d.listed == nil {
		d.listed = map[string]map[string]bool{}
	}
	names, ok := d.listed[dir]
	if !ok {
		names = map[string]bool{}
		entries, _ := fs.ReadDir(d.root.FS(), dir)
		for _, e := range entries {
			names[e.Name()] = true
		}
		d.listed[dir] = names
	}
	return names[base]
}

// read returns a file's bytes, or nil when it does not exist.
func (d *discovery) read(name string) ([]byte, error) {
	if !d.exists(name) {
		return nil, nil
	}
	f, err := d.root.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only: a close error loses nothing
	b, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFileBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", name, maxFileBytes)
	}
	return b, nil
}

// cmdCtx is what one command carries from its CI file.
type cmdCtx struct {
	file, prefix string
	env, matrix  map[string]string
	ciOnly       []string
	unknown      []string
	blocked      string // why no command of this job can be placed
	condition    string // job and step if:
}

// place transposes one simple command, or records why not.
func (d *discovery) place(c shellCmd, x cmdCtx) {
	src := fmt.Sprintf("%s:%d", x.file, c.line)
	if c.problem == "" {
		c.problem = x.blocked
	}
	if c.problem != "" {
		d.notPlaced(src, c.text, c.problem)
		return
	}
	d.noteInvoked(c)
	tool, cat, why := d.classify(c.argv)
	if why != "" {
		d.notPlaced(src, c.text, why)
		return
	}
	env := map[string]string{}
	for k, v := range x.env {
		env[k] = v
	}
	for k, v := range c.env {
		env[k] = v
	}
	s := Step{
		Source: src, Argv: c.argv, Dir: c.dir, Env: env, Matrix: x.matrix, Condition: x.condition,
		Tool: tool, Category: string(cat), Goal: goalOf(d.reg, tool, cat),
		Attestors: d.attestors(tool),
		CIOnly:    mergeUnique(x.ciOnly, c.ciOnly), Unknown: mergeUnique(x.unknown, c.unknown),
		Mode: ModeWarn,
	}
	d.addStep(s, x.prefix)
}

func (d *discovery) addStep(s Step, prefix string) {
	s.Functionary = FunctionaryCIOrAgent
	if len(s.CIOnly)+len(s.Unknown) > 0 {
		s.Functionary = FunctionaryCI // Decided 7: an unclassified input is CI-only
	}
	base := sanitize(prefix + "." + s.Tool)
	d.names[base]++
	s.Name = base
	if n := d.names[base]; n > 1 {
		s.Name = fmt.Sprintf("%s-%d", base, n)
	}
	d.rep.Steps = append(d.rep.Steps, s)
}

// notPlaced records a command once: matrix variants re-read the same line.
func (d *discovery) notPlaced(src, text, why string) {
	np := NotPlaced{Source: src, Text: text, Reason: why}
	for _, x := range d.rep.NotPlaced {
		if x == np {
			return
		}
	}
	d.rep.NotPlaced = append(d.rep.NotPlaced, np)
}

var nameRE = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func sanitize(s string) string {
	s = strings.Trim(nameRE.ReplaceAllString(s, "-"), "-.")
	if s == "" {
		return "step"
	}
	return s
}

// checkCategories are the catalog categories a check falls in; a command in
// any other category (install, deploy, publish, sign) is not transposed.
var checkCategories = map[detection.Category]bool{
	detection.CategoryBuild: true, detection.CategoryUnitTest: true, detection.CategoryIntegrationTest: true,
	detection.CategoryLint: true, detection.CategorySecretScan: true, detection.CategoryVulnerabilityScan: true,
	detection.CategoryComplianceScan: true, detection.CategorySBOMGenerate: true, detection.CategoryImageScan: true,
	detection.CategoryManifestValidate: true, detection.CategoryPolicyEval: true,
	detection.CategoryDependencyVerify: true, detection.CategoryAPISurfaceCheck: true,
}

// classify matches argv against the catalog offline. A make or package
// script target named like a check is a check of that kind.
func (d *discovery) classify(argv []string) (string, detection.Category, string) {
	plan := detection.RunPrePlanWith(d.reg, detection.PrePlan{Argv: argv, Cwd: d.rootPath, NoNetworkProbes: true, Offline: true})
	inf := detection.InferStep(d.reg, plan)
	switch inf.Outcome {
	case detection.StepResolved:
		if !checkCategories[inf.Step] {
			return "", "", "not a check: " + inf.Source + " is " + string(inf.Step)
		}
		return inf.Source, inf.Step, ""
	case detection.StepAmbiguous:
		var names []string
		for _, c := range inf.Candidates {
			names = append(names, c.Detector+"="+string(c.Category))
		}
		return "", "", "ambiguous catalog match: " + strings.Join(names, ", ")
	}
	if runner, target := scriptTarget(argv); target != "" {
		if cat, ok := targetCategory(target); ok {
			return runner, cat, ""
		}
		return "", "", runner + " target " + target + " is not named like a check"
	}
	return "", "", "no catalog tool matches " + argv[0]
}

// targetCategory classifies a target by name: test, lint, vet, check, scan,
// audit, alone or as a prefix (test-unit, lint:fix).
func targetCategory(name string) (detection.Category, bool) {
	for _, k := range []struct {
		word string
		cat  detection.Category
	}{
		{targetTest, detection.CategoryUnitTest}, {"lint", detection.CategoryLint}, {"vet", detection.CategoryLint},
		{"audit", detection.CategoryVulnerabilityScan}, {"scan", detection.CategoryVulnerabilityScan},
		{"check", detection.CategoryLint},
	} {
		if name == k.word || strings.HasPrefix(name, k.word+"-") || strings.HasPrefix(name, k.word+":") || strings.HasPrefix(name, k.word+"_") {
			return k.cat, true
		}
	}
	return "", false
}

// scriptTarget reads `make T`, `npm test`, `npm run T`, `yarn T`, `pnpm run T`
// at the repository root; "" when argv is not one.
func scriptTarget(argv []string) (runner, target string) {
	if len(argv) < 2 {
		return "", ""
	}
	switch argv[0] {
	case runnerMake:
		if strings.HasPrefix(argv[1], "-") {
			return runnerMake, "" // -C, -f: another Makefile than the root one
		}
		return runnerMake, argv[1]
	case runnerNPM, "yarn", "pnpm":
		return argv[0], packageTarget(argv[0], argv[1:])
	}
	return argv[0], ""
}

// packageTarget reads a package manager's arguments: run T, test, or (yarn,
// pnpm) a bare script name.
func packageTarget(runner string, a []string) string {
	switch {
	case a[0] == "run" || a[0] == "run-script":
		if len(a) < 2 {
			return ""
		}
		return a[1]
	case a[0] == targetTest || a[0] == "t":
		return targetTest
	case runner != runnerNPM && !strings.HasPrefix(a[0], "-"):
		return a[0]
	}
	return ""
}

func (d *discovery) noteInvoked(c shellCmd) {
	if c.dir != "." {
		return
	}
	runner, target := scriptTarget(c.argv)
	if target == "" {
		return
	}
	if d.invoked == nil {
		d.invoked = map[string]bool{}
	}
	if runner != runnerMake {
		runner = "package"
	}
	d.invoked[runner+" "+target] = true
}

// attestors: command-run plus what the catalog says the tool emits.
func (d *discovery) attestors(tool string) []string {
	out := []string{attCommandRun}
	det, _, err := d.reg.Lookup(tool)
	if err != nil || det == nil {
		return out
	}
	if !det.DetectionOnly {
		out = append(out, det.Name)
	}
	return append(out, det.EmitsFormats...)
}

// goalOf maps a check to its onboarding goal (catalogGoals in
// cilock/cli/policy_catalog.go: a SARIF-emitting scanner counts for quality).
func goalOf(reg *detection.Registry, tool string, cat detection.Category) string {
	switch cat {
	case detection.CategoryUnitTest, detection.CategoryIntegrationTest:
		return goalTests
	case detection.CategorySecretScan:
		return goalSecrets
	case detection.CategoryLint:
		return goalQuality
	case detection.CategorySBOMGenerate:
		return goalSBOM
	case detection.CategoryVulnerabilityScan:
		if det, _, err := reg.Lookup(tool); err == nil && det != nil && slices.Contains(det.EmitsFormats, "sarif") {
			return goalQuality
		}
	}
	return ""
}

// baseline is today's default protection (jade/factory/edge/git/defaultprotection.js:29)
// plus no-secrets (jade/factory/edge/git/policies.js:1607) in Warn.
func baseline() []Baseline {
	return []Baseline{
		{Preset: "signed", Mode: "block", Cite: "defaultprotection.js:22: signed is never Warn"},
		{Preset: "git-metadata", Mode: ModeWarn, Cite: "defaultprotection.js:29"},
		{Preset: "agent-metadata", Mode: ModeWarn, Cite: "defaultprotection.js:29"},
		{Preset: "no-secrets", Mode: ModeWarn, Cite: "policies.js:1607"},
	}
}

// standards is what each onboarding goal answers to. Every goal is one the
// team can decline; the citation is why it is asked at all (design, Decided 10).
var standards = map[string]string{ //nolint:gosec // G101: published-standard citations; goalSecrets is a goal id, not a credential
	goalTests:   "NIST SP 800-218 (SSDF v1.1) PW.8.2: scope, design and perform tests of executable code and document the results",
	goalQuality: "NIST SP 800-218 (SSDF v1.1) PW.7.2: perform code analysis against secure coding standards and triage what it finds",
	goalSBOM:    "NIST SP 800-218 (SSDF v1.1) PS.3.2: collect and maintain provenance data for each release, e.g. in an SBOM (EO 14028 4(e)(vii))",
	goalSecrets: "OWASP Top 10 CI/CD Security Risks, CICD-SEC-6 Insufficient Credential Hygiene: keep credentials out of code and pipelines",
}

// goalIDs are the four onboarding goals (design, Decided 3).
var goalIDs = []string{goalTests, goalSecrets, goalQuality, goalSBOM}

// recommended is one catalog tool per goal and language; syft reads any tree.
var recommended = map[string]map[string]string{
	goalTests:   {"go": toolGotestsum, langJS: toolJest, langPy: toolPytest},
	goalQuality: {"go": toolStaticcheck, langJS: toolBiome, langPy: toolRuff},
	goalSBOM:    {"go": toolSyft, langJS: toolSyft, langPy: toolSyft, "": toolSyft},
}

func (d *discovery) goals(declined []string) {
	no := map[string]bool{}
	for _, g := range declined {
		no[g] = true
	}
	for _, id := range goalIDs {
		g := Goal{ID: id, Standard: standards[id]}
		covered, conditional := d.coverage(id)
		switch {
		case covered != "":
			g.CoveredBy = covered
		case id == goalSecrets:
			g.CoveredBy = "no-secrets" // the baseline scans every push
		case no[id]:
			g.Declined = true
		default:
			d.ask(&g, conditional)
		}
		d.rep.Goals = append(d.rep.Goals, g)
	}
}

// coverage names the first unconditional step that checks goal id, else the
// first conditional one.
func (d *discovery) coverage(id string) (covered, conditional string) {
	for _, s := range d.rep.Steps {
		switch {
		case s.Goal != id:
		case s.Condition == "":
			return s.Name, ""
		case conditional == "":
			conditional = s.Name
		}
	}
	return "", conditional
}

// ask writes the one question for an uncovered goal, recommending a
// standalone target first, then the catalog tool for the language.
func (d *discovery) ask(g *Goal, conditional string) {
	g.Question = "Nothing in this repository's CI checks " + g.ID + ". Add a Warn step for it?"
	switch n := len(d.rep.Delegated) + len(d.rep.Unsupported); {
	case conditional != "":
		g.CoverageUnknown = true
		g.Question = fmt.Sprintf("Only %s checks %s, and it runs under an if: condition. Add a Warn step that always runs?", conditional, g.ID)
	case n > 0:
		g.CoverageUnknown = true
		g.Question = fmt.Sprintf("Nothing discovery read checks %s, but %d delegated reference(s) or CI file(s) were not read. Does one of them? If not, add a Warn step for it?", g.ID, n)
	}
	g.Recommended, g.Source = d.rep.recommend(g.ID)
}

// recommend is the one check discovery would offer for a goal: a standalone
// target of the repository first (with its source), then the catalog tool for
// its language.
func (r *Report) recommend(goal string) (command, source string) {
	for _, t := range r.Standalone {
		if t.Goal == goal {
			return t.Command, t.Source
		}
	}
	return recommended[goal][r.Language], ""
}

// language names the repository's main language from its root manifests.
func (d *discovery) language() string {
	for _, m := range []struct{ file, lang string }{
		{"go.mod", "go"}, {"package.json", langJS}, {"pyproject.toml", langPy},
		{"requirements.txt", langPy}, {"setup.py", langPy},
	} {
		if d.exists(m.file) {
			return m.lang
		}
	}
	return ""
}

// unsupported names CI configuration this reader does not parse (Decided 9).
func (d *discovery) unsupported() {
	for _, u := range []Unsupported{
		{"Jenkinsfile", "jenkins"}, {".circleci/config.yml", "circleci"}, {"bitbucket-pipelines.yml", "bitbucket"},
		{"azure-pipelines.yml", "azure-devops"}, {".travis.yml", "travis"}, {".drone.yml", "drone"},
		{".buildkite/pipeline.yml", "buildkite"},
	} {
		if d.exists(u.File) {
			d.rep.Unsupported = append(d.rep.Unsupported, u)
		}
	}
}

// normalize gives empty lists, not null.
func (d *discovery) normalize() {
	r := d.rep
	if r.Steps == nil {
		r.Steps = []Step{}
	}
	if r.Standalone == nil {
		r.Standalone = []Target{}
	}
	if r.Actions == nil {
		r.Actions = []Action{}
	}
	if r.NotPlaced == nil {
		r.NotPlaced = []NotPlaced{}
	}
	if r.Delegated == nil {
		r.Delegated = []Delegated{}
	}
	if r.Unsupported == nil {
		r.Unsupported = []Unsupported{}
	}
}

func mergeUnique(a, b []string) []string {
	var out []string
	for _, s := range append(append([]string(nil), a...), b...) {
		out = appendUnique(out, s)
	}
	return out
}
