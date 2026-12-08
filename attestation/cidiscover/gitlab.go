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
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

const gitlabFile = ".gitlab-ci.yml"

// gitlabGlobal are top-level keys that are not jobs.
var gitlabGlobal = map[string]bool{
	"stages": true, "variables": true, keyInclude: true, "default": true, "workflow": true,
	"image": true, "services": true, "before_script": true, "after_script": true, "cache": true, "pages": false,
}

// gitlabTop is what the file's top level gives every job.
type gitlabTop struct {
	vars           map[string]string
	before         *yaml.Node
	every, unknown []string
}

func (d *discovery) gitlab() error {
	b, err := d.read(gitlabFile)
	if err != nil || b == nil {
		return err
	}
	top, header, why := gitlabConfig(b)
	if top == nil {
		d.notPlaced(gitlabFile+":1", "", why)
		return nil
	}
	g := d.gitlabTopLevel(top)
	jobs := 0
	for i := 0; i+1 < len(top.Content); i += 2 {
		k, job := top.Content[i], top.Content[i+1]
		// A lone "spec" key is a component header with no pipeline. After a
		// header document it is an ordinary job name.
		if gitlabGlobal[k.Value] || (k.Value == "spec" && !header) || strings.HasPrefix(k.Value, ".") || job.Kind != yaml.MappingNode {
			continue
		}
		jobs++
		d.gitlabJob(k.Value, job, g)
	}
	if jobs == 0 {
		// A pipeline that defines no job is either empty or built from
		// something this reader did not follow; say so rather than report a
		// repository with nothing to check.
		d.notPlaced(gitlabFile+":1", "", "no job is defined in this file")
	}
	return nil
}

func (d *discovery) gitlabTopLevel(top *yaml.Node) gitlabTop {
	g := gitlabTop{vars: gitlabVars(get(top, "variables")), before: get(top, "before_script")}
	def := get(top, "default")
	if get(def, "before_script") != nil {
		g.before = get(def, "before_script")
	}
	if inc := get(top, keyInclude); inc != nil {
		d.gitlabIncludes(inc)
		// An included file may set variables, defaults or services for every job.
		g.unknown = append(g.unknown, "include: configuration discovery did not read")
	}
	if get(top, "services") != nil || get(def, "services") != nil {
		g.every = append(g.every, "default services")
	}
	return g
}

func (d *discovery) gitlabJob(id string, job *yaml.Node, g gitlabTop) {
	x := cmdCtx{file: gitlabFile, prefix: "gitlab." + id, env: copyMap(g.vars), unknown: g.unknown, condition: gitlabCondition(job)}
	if ext := get(job, "extends"); ext != nil {
		d.rep.Delegated = append(d.rep.Delegated, Delegated{
			Ref: id + " extends", Source: fmt.Sprintf("%s:%d", gitlabFile, ext.Line),
			Reason: "extends is not followed: the job's inherited script is not read",
		})
		// A parent's before_script, variables or services change where and
		// with what this script runs.
		x.blocked = "job uses extends: its inherited context is not read"
	}
	if p := get(job, "parallel"); p != nil && get(p, "matrix") != nil {
		d.notPlaced(fmt.Sprintf("%s:%d", gitlabFile, p.Line), id, "parallel matrix is not expanded")
		return
	}
	for k, v := range gitlabVars(get(job, "variables")) {
		x.env[k] = v
	}
	x.ciOnly = append([]string(nil), g.every...)
	for _, k := range []string{"services", "secrets", "environment", "id_tokens"} {
		if get(job, k) != nil {
			x.ciOnly = append(x.ciOnly, "job "+k)
		}
	}
	before := get(job, "before_script")
	if before == nil {
		before = g.before
	}
	// before_script and script run in one shell: a cd in one moves the other.
	sh := &shellState{dir: ".", vars: copyMap(x.env), exported: map[string]string{}, ciVar: gitlabCIVar, safeVar: runnerVar}
	for _, block := range []*yaml.Node{before, get(job, "script")} {
		for _, item := range scriptItems(block) {
			d.gitlabScript(id, item, sh, x)
		}
	}
}

// gitlabCondition names what may keep a job from running: rules, only or
// except, or a when other than on_success.
func gitlabCondition(job *yaml.Node) string {
	var parts []string
	for _, k := range []string{"rules", "only", "except"} {
		if get(job, k) != nil {
			parts = append(parts, k)
		}
	}
	if w := get(job, "when"); w != nil && w.Value != "on_success" {
		parts = append(parts, "when: "+w.Value)
	}
	return strings.Join(parts, "; ")
}

func (d *discovery) gitlabScript(id string, item *yaml.Node, sh *shellState, x cmdCtx) {
	if item.Tag == "!reference" || item.Kind != yaml.ScalarNode {
		d.notPlaced(fmt.Sprintf("%s:%d", gitlabFile, item.Line), id, "!reference and nested script entries are not read")
		return
	}
	first := item.Line
	if item.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		first++
	}
	for _, l := range scriptLines(item.Value, first) {
		for _, c := range sh.commands(l) {
			d.place(c, x)
		}
	}
}

func (d *discovery) gitlabIncludes(inc *yaml.Node) {
	items := []*yaml.Node{inc}
	if inc.Kind == yaml.SequenceNode {
		items = inc.Content
	}
	for _, it := range items {
		ref := it.Value
		if it.Kind == yaml.MappingNode {
			var parts []string
			for i := 0; i+1 < len(it.Content); i += 2 {
				parts = append(parts, it.Content[i].Value+"="+it.Content[i+1].Value)
			}
			ref = strings.Join(parts, " ")
		}
		d.rep.Delegated = append(d.rep.Delegated, Delegated{
			Ref: ref, Source: fmt.Sprintf("%s:%d", gitlabFile, it.Line), Reason: "include is not followed: its jobs are not read",
		})
	}
}

// topMapping parses b (YAML, or JSON, which is YAML) to its top-level
// mapping, keeping line numbers; nil when it is not one.
// gitlabConfig is the mapping that holds the pipeline. A file that opens with
// a spec header (a component's inputs) is two YAML documents separated by ---
// and the pipeline is the second; any other file with several documents is
// not read.
func gitlabConfig(b []byte) (top *yaml.Node, header bool, why string) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var docs []*yaml.Node
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
			return nil, false, "does not parse as a YAML mapping"
		}
		docs = append(docs, doc.Content[0])
		if len(docs) > 2 {
			break
		}
	}
	switch {
	case len(docs) == 1:
		return docs[0], false, ""
	case len(docs) == 2 && len(docs[0].Content) == 2 && docs[0].Content[0].Value == "spec":
		return docs[1], true, ""
	}
	return nil, false, "holds several YAML documents and is not a spec header followed by a pipeline"
}

func topMapping(b []byte) *yaml.Node {
	var doc yaml.Node
	if yaml.Unmarshal(b, &doc) != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil
	}
	return doc.Content[0]
}

// scriptItems lists a script block's entries: a string or a list.
func scriptItems(n *yaml.Node) []*yaml.Node {
	switch {
	case n == nil:
		return nil
	case n.Kind == yaml.SequenceNode:
		return n.Content
	}
	return []*yaml.Node{n}
}

// gitlabVars reads `variables:`; a value may be a string or {value: ...}.
func gitlabVars(n *yaml.Node) map[string]string {
	out := map[string]string{}
	if n == nil || n.Kind != yaml.MappingNode {
		return out
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		v := n.Content[i+1]
		if v.Kind == yaml.MappingNode {
			v = get(v, "value")
		}
		if v != nil && v.Kind == yaml.ScalarNode {
			out[n.Content[i].Value] = v.Value
		}
	}
	return out
}

func get(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func gitlabCIVar(name string) bool {
	return strings.HasPrefix(name, "CI_") || strings.HasPrefix(name, "GITLAB_") || name == "CI"
}
