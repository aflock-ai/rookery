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
	"io/fs"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	workflowDir = ".github/workflows"
	keyInclude  = "include"
)

type ghDefaults struct {
	Run struct {
		WorkingDirectory string `yaml:"working-directory"`
		Shell            string `yaml:"shell"`
	} `yaml:"run"`
}

type ghWorkflow struct {
	Env      map[string]string `yaml:"env"`
	Defaults ghDefaults        `yaml:"defaults"`
	Jobs     yaml.Node         `yaml:"jobs"`
}

type ghJob struct {
	If          string            `yaml:"if"`
	Uses        yaml.Node         `yaml:"uses"`
	Env         map[string]string `yaml:"env"`
	Defaults    ghDefaults        `yaml:"defaults"`
	Services    yaml.Node         `yaml:"services"`
	Environment yaml.Node         `yaml:"environment"`
	Strategy    struct {
		Matrix yaml.Node `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []ghStep `yaml:"steps"`
}

type ghStep struct {
	If               string            `yaml:"if"`
	With             map[string]string `yaml:"with"`
	Run              yaml.Node         `yaml:"run"`
	Uses             yaml.Node         `yaml:"uses"`
	Env              map[string]string `yaml:"env"`
	WorkingDirectory string            `yaml:"working-directory"`
	Shell            string            `yaml:"shell"`
}

func (d *discovery) github() error {
	entries, err := fs.ReadDir(d.root.FS(), workflowDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && (strings.HasSuffix(e.Name(), ".yml") || strings.HasSuffix(e.Name(), ".yaml")) {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	for _, name := range files {
		file := workflowDir + "/" + name
		b, err := d.read(file)
		if err != nil {
			return err
		}
		var wf ghWorkflow
		if err := yaml.Unmarshal(b, &wf); err != nil {
			d.notPlaced(file+":1", "", "workflow does not parse: "+err.Error())
			continue
		}
		stem := strings.TrimSuffix(strings.TrimSuffix(name, ".yml"), ".yaml")
		for i := 0; i+1 < len(wf.Jobs.Content); i += 2 {
			id := wf.Jobs.Content[i].Value
			var job ghJob
			if err := wf.Jobs.Content[i+1].Decode(&job); err != nil {
				d.notPlaced(fmt.Sprintf("%s:%d", file, wf.Jobs.Content[i].Line), id, "job does not parse: "+err.Error())
				continue
			}
			d.githubJob(file, stem+"."+id, wf, job)
		}
	}
	return nil
}

func (d *discovery) githubJob(file, prefix string, wf ghWorkflow, job ghJob) {
	if job.Uses.Value != "" {
		d.rep.Delegated = append(d.rep.Delegated, Delegated{
			Ref: job.Uses.Value, Source: fmt.Sprintf("%s:%d", file, job.Uses.Line),
			Reason: "reusable workflow: its checks are not read",
		})
		return
	}
	combos, why := expandMatrix(job.Strategy.Matrix)
	if why != "" {
		d.notPlaced(fmt.Sprintf("%s:%d", file, job.Strategy.Matrix.Line), prefix, why)
		return
	}
	var jobCI []string
	if !job.Services.IsZero() {
		jobCI = append(jobCI, "job services")
	}
	if !job.Environment.IsZero() {
		jobCI = append(jobCI, "deployment environment")
	}
	for ci, m := range combos {
		x := cmdCtx{file: file, prefix: prefix, matrix: m, ciOnly: jobCI}
		if len(combos) > 1 {
			x.prefix = fmt.Sprintf("%s.m%d", prefix, ci)
		}
		for _, st := range job.Steps {
			d.githubStep(x, wf, job, st)
		}
	}
}

func (d *discovery) githubStep(x cmdCtx, wf ghWorkflow, job ghJob, st ghStep) {
	ex := ghExpr{matrix: x.matrix}
	x.env = stepEnv(&ex, wf, job, st)
	if job.If != "" || st.If != "" {
		x.condition = strings.TrimSpace("job: " + job.If + "; step: " + st.If)
	}
	if st.Uses.Value != "" {
		with := map[string]string{}
		for k, v := range st.With {
			with[k] = ex.sub(v, x.env)
		}
		x.ciOnly, x.unknown = mergeUnique(x.ciOnly, ex.ciOnly), ex.unknown
		d.githubAction(x, st.Uses, with)
		return
	}
	if st.Run.Value != "" {
		d.githubRun(x, &ex, wf, job, st)
	}
}

// stepEnv merges workflow, job and step env. ${{ env.X }} in a layer reads
// the layers outside it, never the map being written, so the result does not
// depend on map order.
func stepEnv(ex *ghExpr, wf ghWorkflow, job ghJob, st ghStep) map[string]string {
	env := map[string]string{}
	for _, layer := range []map[string]string{wf.Env, job.Env, st.Env} {
		outer := copyMap(env)
		for k, v := range layer {
			env[k] = ex.sub(v, outer)
		}
	}
	return env
}

func (d *discovery) githubRun(x cmdCtx, ex *ghExpr, wf ghWorkflow, job ghJob, st ghStep) {
	first := st.Run.Line
	if st.Run.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		first++
	}
	if shell := firstNonEmpty(st.Shell, job.Defaults.Run.Shell, wf.Defaults.Run.Shell); !posixShell(shell) {
		d.notPlaced(fmt.Sprintf("%s:%d", x.file, first), st.Run.Value, "shell "+shell+" is not read")
		return
	}
	dir := cleanRel(ex.sub(firstNonEmpty(st.WorkingDirectory, job.Defaults.Run.WorkingDirectory, wf.Defaults.Run.WorkingDirectory, "."), x.env))
	if strings.Contains(dir, "$") {
		dir = "" // an unresolved expression or variable
	}
	body := ex.sub(st.Run.Value, x.env)
	x.ciOnly, x.unknown = mergeUnique(x.ciOnly, ex.ciOnly), ex.unknown
	sh := &shellState{dir: dir, vars: copyMap(x.env), exported: map[string]string{}, ciVar: githubCIVar, safeVar: runnerVar}
	for _, l := range scriptLines(body, first) {
		for _, c := range sh.commands(l) {
			d.place(c, x)
		}
	}
}

// posixShell: the default shell, bash or sh, with or without arguments.
func posixShell(shell string) bool {
	name, _, _ := strings.Cut(shell, " ")
	return shell == "" || name == "bash" || name == "sh"
}

// knownActions names the upstream actions that run a catalog tool, by their
// full owner/repository[/path]: a same-named action from another owner is
// another program.
var knownActions = map[string]string{
	"aquasecurity/trivy-action":    "trivy",
	"github/codeql-action/analyze": "codeql",
	"gitleaks/gitleaks-action":     "gitleaks",
	"anchore/sbom-action":          toolSyft,
	"anchore/scan-action":          "grype",
	"trufflesecurity/trufflehog":   "trufflehog",
	"bridgecrewio/checkov-action":  "checkov",
	"hadolint/hadolint-action":     "hadolint",
	"aquasecurity/tfsec-action":    "tfsec",
	"google/osv-scanner-action":    "osv-scanner",
	"zaproxy/action-baseline":      "zap",
	"kubescape/github-action":      "kubescape",
}

// githubAction transposes an action knownActions names and lists every other one.
func (d *discovery) githubAction(x cmdCtx, uses yaml.Node, with map[string]string) {
	src := fmt.Sprintf("%s:%d", x.file, uses.Line)
	ref, _, _ := strings.Cut(uses.Value, "@")
	if s, ok := d.actionStep(knownActions[ref]); ok {
		s.Source, s.Uses, s.With, s.Dir, s.Env, s.Matrix, s.Condition = src, uses.Value, with, ".", x.env, x.matrix, x.condition
		// An action step runs on the CI runner by construction.
		s.CIOnly, s.Unknown = mergeUnique(x.ciOnly, []string{"GitHub Actions step"}), x.unknown
		d.addStep(s, x.prefix)
		return
	}
	for _, a := range d.rep.Actions {
		if a.Source == src {
			return // a matrix variant re-reads the same step
		}
	}
	d.rep.Actions = append(d.rep.Actions, Action{Uses: uses.Value, Source: src})
}

// actionStep is the step a catalog tool's action becomes, when it is a check.
func (d *discovery) actionStep(tool string) (Step, bool) {
	if tool == "" {
		return Step{}, false
	}
	det, _, err := d.reg.Lookup(tool)
	if err != nil || det == nil {
		return Step{}, false
	}
	cat := det.PrimaryCategory
	if cat == "" && len(det.Category) > 0 {
		cat = det.Category[0]
	}
	if !checkCategories[cat] {
		return Step{}, false
	}
	// No command-run: an action is not a command cilock wraps.
	return Step{Tool: tool, Category: string(cat), Goal: goalOf(d.reg, tool, cat), Attestors: d.attestors(tool)[1:], Mode: ModeWarn}, true
}

// ghExpr substitutes ${{ }} expressions it can resolve and records the rest.
type ghExpr struct {
	matrix          map[string]string
	ciOnly, unknown []string
}

var exprRE = regexp.MustCompile(`\$\{\{\s*(.*?)\s*\}\}`)
var simpleRefRE = regexp.MustCompile(`^(matrix|env|secrets)\.([A-Za-z0-9_-]+)$`)

func (e *ghExpr) sub(s string, env map[string]string) string {
	return exprRE.ReplaceAllStringFunc(s, func(m string) string {
		expr := exprRE.FindStringSubmatch(m)[1]
		ref := simpleRefRE.FindStringSubmatch(expr)
		if ref == nil {
			e.ciOnly = appendUnique(e.ciOnly, "CI expression "+expr)
			return m
		}
		switch ref[1] {
		case "matrix":
			if v, ok := e.matrix[ref[2]]; ok {
				return v
			}
			e.unknown = appendUnique(e.unknown, "expression "+expr+" names no matrix value")
		case "env":
			if v, ok := env[ref[2]]; ok && !strings.Contains(v, "${{") {
				return v
			}
			e.unknown = appendUnique(e.unknown, "expression "+expr+" has no definition in the repository")
		default: // secrets
			e.ciOnly = appendUnique(e.ciOnly, "secret "+ref[2])
		}
		return m
	})
}

// maxVariants is GitHub's own limit on the jobs one matrix generates.
const maxVariants = 256

var errTooManyVariants = fmt.Sprintf("matrix has more than %d variants", maxVariants)

// expandMatrix lists a job's matrix variants in declaration order, with
// GitHub's include and exclude applied. One empty variant when there is none.
func expandMatrix(n yaml.Node) ([]map[string]string, string) {
	if n.IsZero() {
		return []map[string]string{nil}, ""
	}
	if n.Kind != yaml.MappingNode {
		return nil, "matrix from an expression is not expanded"
	}
	m, why := readMatrix(&n)
	if why != "" {
		return nil, why
	}
	var kept []map[string]string
	for _, c := range m.combos {
		if !matchesAny(c, m.exclude) {
			kept = append(kept, c)
		}
	}
	if m.axes == 0 {
		kept = nil // only include: each entry is its own variant
	}
	kept = applyIncludes(kept, m.include)
	if len(kept) > maxVariants {
		return nil, errTooManyVariants
	}
	if len(kept) == 0 || (len(kept) == 1 && len(kept[0]) == 0) {
		return []map[string]string{nil}, ""
	}
	return kept, ""
}

type matrix struct {
	axes             int
	combos           []map[string]string
	include, exclude []map[string]string
}

// readMatrix builds the cartesian product of a matrix's axes, refusing one
// past maxVariants before it is allocated.
func readMatrix(n *yaml.Node) (matrix, string) {
	m := matrix{combos: []map[string]string{{}}}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i].Value, n.Content[i+1]
		if k == keyInclude || k == "exclude" {
			list, ok := scalarMaps(v)
			if !ok {
				return m, "matrix " + k + " is not a list of scalar maps"
			}
			if k == keyInclude {
				m.include = list
			} else {
				m.exclude = list
			}
			continue
		}
		if v.Kind != yaml.SequenceNode {
			return m, "matrix key " + k + " is not a list"
		}
		if len(m.combos)*len(v.Content) > maxVariants {
			return m, errTooManyVariants
		}
		next, why := product(m.combos, k, v.Content)
		if why != "" {
			return m, why
		}
		m.combos, m.axes = next, m.axes+1
	}
	return m, ""
}

func product(combos []map[string]string, k string, values []*yaml.Node) ([]map[string]string, string) {
	next := make([]map[string]string, 0, len(combos)*len(values))
	for _, c := range combos {
		for _, item := range values {
			if item.Kind != yaml.ScalarNode {
				return nil, "matrix key " + k + " has a non-scalar value"
			}
			m := copyMap(c)
			m[k] = item.Value
			next = append(next, m)
		}
	}
	return next, ""
}

// applyIncludes adds each include's keys to every original combination it
// does not contradict, or appends it as a new variant. A later include
// never extends a combination an earlier include created.
func applyIncludes(kept, include []map[string]string) []map[string]string {
	base := map[string]bool{}
	if len(kept) > 0 {
		for k := range kept[0] {
			base[k] = true
		}
	}
	orig := len(kept)
	for _, inc := range include {
		added := false
		for _, c := range kept[:orig] {
			if agrees(c, inc, base) {
				extend(c, inc, base)
				added = true
			}
		}
		if !added {
			kept = append(kept, copyMap(inc))
		}
	}
	return kept
}

func extend(c, inc map[string]string, base map[string]bool) {
	for k, v := range inc {
		if !base[k] {
			c[k] = v
		}
	}
}

// agrees: inc sets no original key to a different value than c.
func agrees(c, inc map[string]string, base map[string]bool) bool {
	for k, v := range inc {
		if base[k] && c[k] != v {
			return false
		}
	}
	return true
}

func matchesAny(c map[string]string, list []map[string]string) bool {
	for _, ex := range list {
		all := true
		for k, v := range ex {
			if c[k] != v {
				all = false
			}
		}
		if all {
			return true
		}
	}
	return false
}

func scalarMaps(n *yaml.Node) ([]map[string]string, bool) {
	if n.Kind != yaml.SequenceNode {
		return nil, false
	}
	var out []map[string]string
	for _, item := range n.Content {
		var m map[string]string
		if item.Decode(&m) != nil {
			return nil, false
		}
		out = append(out, m)
	}
	return out, true
}

func githubCIVar(name string) bool {
	return strings.HasPrefix(name, "GITHUB_") || strings.HasPrefix(name, "RUNNER_") || name == "CI"
}

func runnerVar(name string) bool {
	switch name {
	case "HOME", "PATH", "PWD", "USER", "SHELL", "TMPDIR":
		return true
	}
	return false
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func copyMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
