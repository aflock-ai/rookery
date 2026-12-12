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

package cidiscover

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/policy"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/policy/seededrules"
	"github.com/sigstore/fulcio/pkg/certificate"
)

// Draft turns a Report into the policy bytes `--policy` and
// pushgate_policy_draft take (design stage 2, docs/design/planned/
// pushgate-policy-discovery.md, Decided 16 to 19). A gate is as strong as its
// rules, so a step asserts an outcome the evidence can show: a test step
// requires test-results with no failed or errored test, a scanner that writes
// SARIF requires no result at level error, and every step requires the git
// attestation that binds its evidence to the commit. The exit code stays as a
// second rule, and the command is pinned only when the person asks for it:
// who runs the step and how is the agent's decision, not the policy's. A step
// whose tool emits no outcome attestor the catalog knows can assert only the
// exit code, and the draft says so on the step.

const (
	// The platform's auto-inject sentinels (cilock/internal/policy/validate.go
	// PlatformRootPlaceholder and PlatformTSAPlaceholder): hydration fills
	// them with the platform's own trust material.
	rootSentinel = "fulcio-root"
	tsaSentinel  = "platform-tsa"

	typeCommandRun  = "https://aflock.ai/attestations/command-run/v0.2"
	typeGit         = "https://aflock.ai/attestations/git/v0.1"
	typeTestResults = "https://aflock.ai/attestations/test-results/v0.1"
	typeSARIF       = "https://aflock.ai/attestations/sarif/v0.1"
	// The types of the collection entry the sbom attestor writes, by the format
	// of the SBOM (measured with cilock 4.10 and syft: `cilock run -a sbom --
	// syft dir:. -o <format>=<file>` records the SBOM's own predicate type, not
	// an aflock.ai one).
	typeSBOM     = "https://cyclonedx.org/bom"
	typeSBOMSPDX = "https://spdx.dev/Document"
	typeSBOMSyft = "https://aflock.ai/attestations/sbom/syft-json/v0.1"

	githubIssuer = "https://token.actions.githubusercontent.com"
	githubHost   = "github.com"

	// Where each step's evidence comes from.
	OriginCI  = "ci"  // a check the repository's CI already runs
	OriginGap = "gap" // a goal the person accepted
)

// literal refuses a value that would mean something other than itself inside a
// certificate-constraint pattern (policy.CertPatternLiteral: * ? [ ] { } and the
// escape, as the matcher defines them). Every value interpolated into a signer
// pattern goes through it, so a workflow named ci[12].yml cannot admit ci1.yml
// and ci2.yml, and a name the matcher would read as a glob is never a signer.
func literal(what, v string) error {
	if !policy.CertPatternLiteral(v) {
		return fmt.Errorf("%s %q holds a character a certificate pattern would read as a glob, so it cannot name a signer", what, v)
	}
	return nil
}

// RepoRef names the repository the draft is for, for the CI identity a
// CI-only step admits. Host is the forge's host name and Path its project
// path: "github.com" and "owner/name", or "gitlab.com" and "group/sub/project".
type RepoRef struct {
	Host string
	Path string
}

var (
	repoHostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	// repoPathRE is a path of words with no glob metacharacter: the path is
	// written into a certificate constraint that treats * ? { [ as patterns.
	repoPathRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)+$`)
)

// ParseRepo reads owner/name (GitHub), host/path, or an https URL of either.
func ParseRepo(s string) (RepoRef, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://"), ".git")
	s = strings.Trim(s, "/")
	host, path := githubHost, s
	if first, rest, ok := strings.Cut(s, "/"); ok && strings.Contains(first, ".") {
		host, path = strings.ToLower(first), rest
	}
	if !repoHostRE.MatchString(host) || !repoPathRE.MatchString(path) || strings.Contains(path, "..") {
		return RepoRef{}, fmt.Errorf("repo %q: want owner/name, host/group/project or the https URL of one", s)
	}
	if host == githubHost && strings.Count(path, "/") != 1 {
		return RepoRef{}, fmt.Errorf("repo %q: a GitHub repository is owner/name", s)
	}
	return RepoRef{Host: host, Path: path}, nil
}

// DraftOptions are what the platform knows and discovery cannot.
type DraftOptions struct {
	// Repo is the repository the draft is for; a CI-only step needs it.
	Repo RepoRef
	// TrustDomain and TenantID name the agents this platform mints for the
	// tenant (spiffe://<domain>/tenant/<id>/agent/*). Both are required: a
	// draft that names no signer would refuse every push.
	TrustDomain string
	TenantID    string
	// PinCommands also pins each step's argv, for a person who wants the gate
	// to accept only that command. Off by default (Decided 16).
	PinCommands bool
	// Accept are the goal ids the person said yes to; each adds a step.
	Accept []string
	// Expires is the policy's expiry (default: the UTC midnight a year after
	// today, so one discovery repeated the same day yields the same bytes and
	// the digest a validation reports is the digest a proposal shows).
	Expires time.Time
}

// DraftStep is one step of the draft as the person reads it.
type DraftStep struct {
	Name          string            `json:"name"`
	Origin        string            `json:"origin"`
	Source        string            `json:"source"` // file:line of the CI command, or of the accepted target
	Argv          []string          `json:"argv"`
	Dir           string            `json:"working_directory"`
	Env           map[string]string `json:"env,omitempty"`
	Matrix        map[string]string `json:"matrix,omitempty"`
	Goal          string            `json:"goal,omitempty"`
	Functionaries []string          `json:"functionaries"` // "ci", "agent"
	// SuggestedCommand is one way to record this step's evidence. It is a
	// suggestion: the policy does not name who runs the step or how.
	SuggestedCommand string `json:"suggested_command"`
	// Rules says in plain words what the gate checks for this step.
	Rules []string `json:"rules"`
	// ExitCodeOnly is true when the only outcome the step asserts is that a
	// command exited 0, which says nothing about what the command found.
	ExitCodeOnly bool     `json:"checks_only_exit_code"`
	Attestors    []string `json:"attestors"` // what the evidence must carry
	Mode         string   `json:"mode"`

	pin   bool   // pin the argv (DraftOptions.PinCommands)
	needs string // what the command must do for the gate to be satisfiable, shown in Rules
}

// Omission is a discovered check the draft does not carry, with the reason.
type Omission struct {
	Name   string `json:"name,omitempty"`
	Source string `json:"source"`
	Reason string `json:"reason"`
}

// Draft is the policy and what it carries.
type Draft struct {
	Policy   *policy.Policy `json:"-"`
	Steps    []DraftStep    `json:"steps"`
	Omitted  []Omission     `json:"omitted"`
	Accepted []string       `json:"accepted_goals"`
	// Questions are the goals the gate still does not check, each a yes or no
	// for the person. A goal CI checks only with a step the draft cannot carry
	// (an action) is asked again: the gate would not see it.
	Questions []Question `json:"questions"`
}

// Question is one yes or no for the person about one goal.
type Question struct {
	Goal            string `json:"goal"`
	Question        string `json:"question"`
	Recommended     string `json:"recommended,omitempty"`
	Source          string `json:"source,omitempty"`
	Standard        string `json:"standard"`
	CoverageUnknown bool   `json:"coverage_unknown,omitempty"`
}

// gapArgv is the argv of each tool discovery recommends for a goal. A
// recommendation that is a standalone target ("make test") is split on spaces.
var gapArgv = map[string][]string{
	toolGotestsum:   {toolGotestsum, "--junitfile", "junit.xml", "./..."},
	toolJest:        {"npx", toolJest},
	toolPytest:      {toolPytest, "--junitxml=junit.xml"},
	toolStaticcheck: {toolStaticcheck, "./..."},
	toolBiome:       {"npx", "@biomejs/biome", "ci", "."},
	toolRuff:        {toolRuff, "check", "."},
	toolSyft:        {toolSyft, "dir:.", "-o", "cyclonedx-json=sbom.cdx.json"},
}

// writesTestReport are the recommended test tools whose argv in gapArgv writes
// a JUnit report into the working directory.
var writesTestReport = map[string]bool{toolGotestsum: true, toolPytest: true}

// Draft builds the policy from the report. It never signs, publishes or
// assigns: the bytes are a proposal for the server to validate and a person
// to approve.
func (r *Report) Draft(o DraftOptions) (*Draft, error) {
	if o.TrustDomain == "" || o.TenantID == "" {
		return nil, errors.New("a draft needs the trust domain and tenant of the agents that may sign it")
	}
	if o.Expires.IsZero() {
		o.Expires = time.Now().UTC().Truncate(24*time.Hour).AddDate(1, 0, 0)
	}
	if err := literal("trust domain", strings.ToLower(o.TrustDomain)); err != nil {
		return nil, err
	}
	if err := literal("tenant id", o.TenantID); err != nil {
		return nil, err
	}
	d := &Draft{Steps: []DraftStep{}, Omitted: []Omission{}, Accepted: []string{}}
	p := &policy.Policy{
		Expires:              metav1.NewTime(o.Expires),
		Roots:                map[string]policy.Root{rootSentinel: {}},
		TimestampAuthorities: map[string]policy.Root{tsaSentinel: {}},
		Steps:                map[string]policy.Step{},
	}
	d.Policy = p
	for _, s := range r.Steps {
		if why := notDraftable(s); why != "" {
			d.Omitted = append(d.Omitted, Omission{Name: s.Name, Source: s.Source, Reason: why})
			continue
		}
		ds, fn, why := stepFor(s, o)
		if why != "" {
			d.Omitted = append(d.Omitted, Omission{Name: s.Name, Source: s.Source, Reason: why})
			continue
		}
		if err := addStep(p, d, ds, s.Name, fn); err != nil {
			return nil, err
		}
	}
	for _, a := range r.Actions {
		d.Omitted = append(d.Omitted, Omission{Source: a.Source, Reason: "runs as the action " + a.Uses + ", which cilock cannot wrap: it stays a CI check outside the gate"})
	}
	if err := r.addGaps(p, d, o); err != nil {
		return nil, err
	}
	d.Questions = r.questions(p, d)
	for _, a := range o.Accept {
		switch {
		case !slices.Contains(goalIDs, a):
			return nil, fmt.Errorf("goal %q is not an onboarding goal (want one of %s)", a, strings.Join(goalIDs, ", "))
		case !slices.Contains(d.Accepted, a):
			d.Omitted = append(d.Omitted, Omission{Source: "goal " + a, Reason: "accepted, but nothing was added: it is already covered, or discovery has no recommendation to run for it"})
		}
	}
	return d, nil
}

// notDraftable says why a discovered step cannot be a pinned command.
func notDraftable(s Step) string {
	switch {
	case s.Uses != "" || len(s.Argv) == 0:
		return "runs as the action " + s.Uses + ", which cilock cannot wrap: it stays a CI check outside the gate"
	case s.Mode != ModeWarn:
		return "discovery proposed mode " + s.Mode + "; a draft step never starts anywhere but warn"
	}
	for _, w := range s.Argv {
		if strings.Contains(w, "$") || strings.Contains(w, "`") {
			return "its command holds " + w + ", which the shell fills in at run time: the command that runs differs from the one that could be pinned"
		}
	}
	return ""
}

// stepFor is the DraftStep and the functionaries (in policy order) of one
// discovered check.
func stepFor(s Step, o DraftOptions) (DraftStep, []policy.Functionary, string) {
	var fns []policy.Functionary
	var who []string
	if s.Functionary == FunctionaryCIOrAgent {
		fns = append(fns, agentFunctionary(o))
		who = append(who, "agent")
	}
	ci, why := ciFunctionary(s.Source, o.Repo)
	switch {
	case why == "":
		fns = append(fns, ci)
		who = append(who, "ci")
	case s.Functionary == FunctionaryCI:
		return DraftStep{}, nil, "it needs an input only CI has (or one discovery could not classify), and " + why
	}
	return DraftStep{
		Name: s.Name, Origin: OriginCI, Source: s.Source, Argv: s.Argv, Dir: s.Dir, Env: s.Env, Matrix: s.Matrix, Goal: s.Goal,
		Functionaries: who, Mode: ModeWarn,
		Attestors: s.Attestors, pin: o.PinCommands,
	}, fns, ""
}

func addStep(p *policy.Policy, d *Draft, ds DraftStep, name string, fns []policy.Functionary) error {
	if _, dup := p.Steps[name]; dup {
		return fmt.Errorf("two discovered checks are named %s", name)
	}
	exit := policy.RegoPolicy{Name: seededrules.RuleCommandSucceeded, Module: []byte(seededrules.CommandSucceeded),
		Checks: map[string]string{seededrules.RuleCommandSucceeded: "the command exited 0"}}
	cmdRules := []policy.RegoPolicy{exit}
	ds.Rules = []string{"every piece of evidence is bound to the commit being pushed (git)", "the command exited 0 (command-run)"}
	if ds.pin {
		pin, err := seededrules.CommandPin(ds.Argv)
		if err != nil {
			return fmt.Errorf("step %s: %w", name, err)
		}
		cmdRules = append(cmdRules, policy.RegoPolicy{Name: seededrules.RuleCommandPin, Module: []byte(pin),
			Checks: map[string]string{seededrules.RuleCommandPin: "the command was exactly " + strings.Join(ds.Argv, " ")}})
		ds.Rules = append(ds.Rules, "the command was exactly "+strings.Join(ds.Argv, " "))
	}
	atts := []policy.Attestation{
		{Type: typeGit}, // the commit binding: no rule, its presence is the requirement
		{Type: typeCommandRun, RegoPolicies: cmdRules},
	}
	ds.ExitCodeOnly = true
	names := []string{"git", attCommandRun}
	dropUnwrittenReports(&ds)
	if slices.Contains(ds.Attestors, "test-results") {
		names = append(names, "test-results")
		atts = append(atts, policy.Attestation{Type: typeTestResults, RegoPolicies: []policy.RegoPolicy{{
			Name: seededrules.RuleTestsPass, Module: []byte(seededrules.TestsPass),
			Checks: map[string]string{seededrules.RuleTestsPass: "at least one test passed, and none failed or errored"}}}})
		ds.Rules = append(ds.Rules, "at least one test passed, and none failed or errored (test-results)")
		ds.ExitCodeOnly = false
	}
	if slices.Contains(ds.Attestors, "sarif") {
		names = append(names, "sarif")
		atts = append(atts, policy.Attestation{Type: typeSARIF, RegoPolicies: []policy.RegoPolicy{{
			Name: seededrules.RuleSARIFNoErrors, Module: []byte(seededrules.SARIFNoErrors),
			Checks: map[string]string{seededrules.RuleSARIFNoErrors: "no scanner result at level error"}}}})
		ds.Rules = append(ds.Rules, "the scanner reported no result at level error (sarif)")
		ds.ExitCodeOnly = false
	}
	names, atts = addSBOM(&ds, names, atts)
	if ds.needs != "" {
		ds.Rules = append(ds.Rules, ds.needs)
	}
	ds.Attestors = names
	ds.SuggestedCommand = runLine(name, ds.Dir, ds.Env, ds.Argv, names)
	p.Steps[name] = policy.Step{
		Name:          name,
		Description:   describe(ds),
		Functionaries: fns,
		Attestations:  atts,
	}
	d.Steps = append(d.Steps, ds)
	return nil
}

// dropUnwrittenReports removes, from a discovered step, the report evidence the
// tool registry says its tool CAN emit. Discovery reads the command, not what it
// writes: a report's path can come from a flag, a config file or an environment
// variable (every spelling table tried here was wrong for some command, the last
// one for a linter whose config file names the SARIF path), and requiring a
// report the command never writes makes the step unsatisfiable. Discovered
// steps rely on the exit code for test-results and SARIF. addSBOM handles
// SBOMs separately. Accepted goals keep their required evidence.
// Decided 20 in docs/design/planned/pushgate-policy-discovery.md.
func dropUnwrittenReports(ds *DraftStep) {
	if ds.Origin != OriginCI {
		return
	}
	keep := make([]string, 0, len(ds.Attestors))
	for _, a := range ds.Attestors {
		if a == attTestResults || a == attSARIF {
			ds.Rules = append(ds.Rules, a+" evidence is not required: discovery cannot tell what this command writes; recorded as exit-code only for that part")
			continue
		}
		keep = append(keep, a)
	}
	ds.Attestors = keep
}

// addSBOM adds the SBOM requirement of a step that has one. Presence is the
// requirement: the sbom attestor records the SBOM a command wrote, under the
// SBOM format's own type, so a command that exited 0 without writing one leaves
// the step unsatisfied. A command that is not a form that was run for real gets
// no requirement, and the step says so.
func addSBOM(ds *DraftStep, names []string, atts []policy.Attestation) ([]string, []policy.Attestation) {
	if !slices.Contains(ds.Attestors, "sbom") {
		return names, atts
	}
	if t, ok := sbomType(ds.Argv); ok {
		ds.Rules = append(ds.Rules, "an SBOM was recorded ("+t+")")
		ds.ExitCodeOnly = false
		return append(names, "sbom"), append(atts, policy.Attestation{Type: t})
	}
	if ds.ExitCodeOnly {
		ds.Rules = append(ds.Rules, "SBOM format not recognised; recorded as exit-code only")
	} else {
		ds.Rules = append(ds.Rules, "SBOM format not recognised; recorded as exit-code only for the SBOM part")
	}
	return names, atts
}

func describe(ds DraftStep) string {
	where := ds.Dir
	if where == "" || where == "." {
		where = "the repository root"
	}
	if ds.Origin == OriginGap {
		return fmt.Sprintf("Added at your request (%s): %s, run from %s, exits 0.", ds.Goal, strings.Join(ds.Argv, " "), where)
	}
	keys := make([]string, 0, len(ds.Matrix))
	for k := range ds.Matrix {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	variant := ""
	for _, k := range keys {
		variant += fmt.Sprintf(" %s=%s", k, ds.Matrix[k])
	}
	if variant != "" {
		variant = " (matrix variant:" + variant + ")"
	}
	what := "Checks " + strings.Join(ds.Rules, "; ") + "."
	if ds.ExitCodeOnly {
		what = "Checks only that its command exited 0, not what the command found: " + strings.Join(ds.Rules, "; ") + "."
	}
	return fmt.Sprintf("Transposed from %s%s (%s, run from %s). %s", ds.Source, variant, strings.Join(ds.Argv, " "), where, what)
}

// runLine is the command that records a step's evidence: the pinned argv
// wrapped by cilock under the step's name, from the step's directory.
func runLine(name, dir string, env map[string]string, argv []string, attestors []string) string {
	var b strings.Builder
	if dir != "" && dir != "." {
		b.WriteString("cd " + shellWord(dir) + " && ")
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		b.WriteString(k + "=" + shellWord(env[k]) + " ")
	}
	b.WriteString("cilock run --step " + name)
	// An explicit -a list is exact: it replaces cilock's defaults. A step whose
	// gate requires evidence beyond the git commit and the command (test
	// results, a scan, an SBOM) names each one, and git, which every step needs.
	if extra := evidenceFlags(attestors); len(extra) > 0 {
		b.WriteString(" -a git")
		for _, a := range extra {
			b.WriteString(" -a " + a)
		}
	}
	b.WriteString(" --")
	for _, a := range argv {
		b.WriteString(" " + shellWord(a))
	}
	return b.String()
}

// sbomForms are the only SBOM commands whose collection type is known. Each
// was run for real (cilock 4.10, syft, `cilock run --step s -a git -a sbom --
// <argv>`, 2026-12-10), and the collection held the one SBOM type listed. The
// match is on the whole argv, byte for byte: discovery does not parse the flags
// of arbitrary tools to guess where an SBOM goes or in what format, because each
// guess that was tried (a first format, a format with no file, a second output)
// was wrong for some command. Any other command is an exit-code step.
var sbomForms = map[string]string{
	argvKey("syft", "dir:.", "-o", "cyclonedx-json=sbom.cdx.json"):            typeSBOM,     // measured, also the form the draft writes for an accepted goal
	argvKey("syft", "dir:.", "-o", "cyclonedx-json=sbom.cyclonedx-json.json"): typeSBOM,     // measured
	argvKey("syft", "dir:.", "-o", "spdx-json=sbom.spdx-json.json"):           typeSBOMSPDX, // measured
	argvKey("syft", "dir:.", "-o", "syft-json=sbom.syft-json.json"):           typeSBOMSyft, // measured
}

func argvKey(argv ...string) string { return strings.Join(argv, "\x00") }

// sbomType is the collection type recorded for an SBOM command in sbomForms.
func sbomType(argv []string) (string, bool) {
	t, ok := sbomForms[argvKey(argv...)]
	return t, ok
}

// evidenceFlags are the attestors a step's gate requires beyond git and the
// command itself, which cilock records for every run.
func evidenceFlags(attestors []string) []string {
	var out []string
	for _, a := range attestors {
		if a != "git" && a != attCommandRun && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

var plainWordRE = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

func shellWord(s string) string {
	if plainWordRE.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// agentFunctionary admits any agent this platform mints for the tenant.
func agentFunctionary(o DraftOptions) policy.Functionary {
	return policy.Functionary{Type: "root", CertConstraint: policy.CertConstraint{
		CommonName: policy.AllowAllConstraint, DNSNames: []string{"*"}, Emails: []string{"*"}, Organizations: []string{"*"},
		URIs:  []string{fmt.Sprintf("spiffe://%s/tenant/%s/agent/*", strings.ToLower(o.TrustDomain), o.TenantID)},
		Roots: []string{rootSentinel},
	}}
}

// ciFunctionary admits the one workflow file the command is read from, in
// this repository, on any ref. It returns the reason when it cannot name one.
func ciFunctionary(source string, repo RepoRef) (policy.Functionary, string) {
	file, _, _ := strings.Cut(source, ":")
	var uri, issuer string
	switch {
	case repo.Host == "" || repo.Path == "":
		return policy.Functionary{}, "the draft was not told which repository it is for"
	case literal("repository host", repo.Host) != nil || literal("repository path", repo.Path) != nil:
		return policy.Functionary{}, "the repository " + repo.Host + "/" + repo.Path + " holds a character a certificate pattern would read as a glob"
	case literal("workflow file", file) != nil:
		return policy.Functionary{}, "its file name " + file + " holds a character a certificate pattern would read as a glob (such as * ? [ ] { } or a backslash), so no signer can be named for it without admitting other files"
	case strings.HasPrefix(file, workflowDir+"/"):
		if repo.Host != githubHost {
			return policy.Functionary{}, "a GitHub workflow cannot sign for a repository on " + repo.Host
		}
		uri, issuer = fmt.Sprintf("https://github.com/%s/%s@refs/*", repo.Path, file), githubIssuer
	case file == gitlabFile:
		if repo.Host == githubHost {
			return policy.Functionary{}, "a GitLab pipeline cannot sign for a repository on github.com"
		}
		uri, issuer = fmt.Sprintf("https://%s/%s//%s@refs/*", repo.Host, repo.Path, gitlabFile), "https://"+repo.Host
	default:
		return policy.Functionary{}, "no CI identity is known for " + file
	}
	return policy.Functionary{Type: "root", CertConstraint: policy.CertConstraint{
		CommonName: policy.AllowAllConstraint, DNSNames: []string{"*"}, Emails: []string{"*"}, Organizations: []string{"*"},
		URIs: []string{uri}, Roots: []string{rootSentinel}, Extensions: certificate.Extensions{Issuer: issuer},
	}}, ""
}

// addGaps adds one step per accepted goal the gate does not already check.
func (r *Report) addGaps(p *policy.Policy, d *Draft, o DraftOptions) error {
	for _, id := range goalIDs {
		if !slices.Contains(o.Accept, id) || r.gateChecks(id, p) {
			continue
		}
		rec, src := r.recommend(id)
		argv, ok := gapArgv[rec]
		if !ok {
			argv = strings.Fields(rec) // a standalone target: "make test"
		}
		if len(argv) == 0 {
			continue
		}
		name := "gap." + id
		if src == "" {
			src = "catalog: " + rec
		}
		ds := DraftStep{
			Name: name, Origin: OriginGap, Source: src, Argv: argv, Dir: ".", Goal: id,
			Functionaries: []string{"agent"}, Mode: ModeWarn, pin: o.PinCommands,
		}
		switch id {
		case goalTests:
			// A test goal asserts an outcome, so the gate requires the test
			// results. The test-results attestor reads a JUnit or CTRF report the
			// command writes (measured with cilock 4.10: gotestsum --junitfile
			// and pytest --junitxml do; a bare go test, a make target or jest
			// without jest-junit write none, and with -a test-results those runs
			// fail). For a command not known to write one the gate stays
			// unsatisfiable until it does, which fails closed and is warn mode,
			// and the draft names what the command must write.
			ds.Attestors = []string{"test-results"}
			if !writesTestReport[rec] {
				ds.needs = "the command must write a JUnit XML or CTRF JSON test report (for example junit.xml): discovery cannot tell that `" + strings.Join(argv, " ") + "` does"
			}
		case goalSBOM:
			// An SBOM goal asserts an SBOM exists, not only that a command ran.
			ds.Attestors = []string{"sbom"}
		}
		if err := addStep(p, d, ds, name, []policy.Functionary{agentFunctionary(o)}); err != nil {
			return err
		}
		d.Accepted = append(d.Accepted, id)
	}
	return nil
}

// gateChecks reports whether the gate checks a goal without being asked: the
// baseline scans for secrets on every push, and a step of the draft that is
// not conditional covers its own goal.
func (r *Report) gateChecks(goal string, p *policy.Policy) bool {
	if goal == goalSecrets {
		return true
	}
	// CoveredBy names only the first unconditional check, which may be
	// an omitted action even when the policy carries another check.
	for _, s := range r.Steps {
		if s.Goal != goal || s.Condition != "" {
			continue
		}
		if _, ok := p.Steps[s.Name]; ok {
			return true
		}
	}
	return false
}

// questions are the goals still open once the draft is built. Declined goals
// are not asked again, accepted ones are answered, and a goal that only an
// action covers is asked, because the gate cannot run an action.
func (r *Report) questions(p *policy.Policy, d *Draft) []Question {
	qs := []Question{}
	for _, g := range r.Goals {
		if g.Declined || slices.Contains(d.Accepted, g.ID) || r.gateChecks(g.ID, p) {
			continue
		}
		rec, src := r.recommend(g.ID)
		q := Question{Goal: g.ID, Question: g.Question, Recommended: rec, Source: src, Standard: g.Standard, CoverageUnknown: g.CoverageUnknown}
		if g.CoveredBy != "" { // covered in CI by a step the draft left out
			q.Question = fmt.Sprintf("CI checks %s with %s, which the gate cannot run. Add a Warn step the gate can run for it?", g.ID, g.CoveredBy)
			q.CoverageUnknown = false
		}
		if q.Question == "" {
			continue
		}
		qs = append(qs, q)
	}
	return qs
}
