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
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// makeTargetRE is a rule line `a b: deps`, not an assignment `a := b`.
var makeTargetRE = regexp.MustCompile(`^([A-Za-z0-9_.%/ -]+?)\s*::?(?:[^=]|$)`)

// safeTargetRE is a target name that is one shell word as written: a
// recommendation is copied into a command, so nothing else is offered.
var safeTargetRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]*$`)

// local lists the root Makefile targets and package.json scripts named like
// a check that no CI file calls (design stage 1, "standalone targets").
func (d *discovery) local() error {
	if err := d.makeTargets(); err != nil {
		return err
	}
	return d.packageScripts()
}

func (d *discovery) makeTargets() error {
	for _, mf := range []string{"GNUmakefile", "makefile", "Makefile"} {
		b, err := d.read(mf)
		if err != nil || b != nil {
			for i, l := range strings.Split(string(b), "\n") {
				d.makeRule(mf, i+1, l)
			}
			return err // make reads the first of these it finds
		}
	}
	return nil
}

func (d *discovery) makeRule(file string, line int, l string) {
	if strings.HasPrefix(l, "\t") || strings.HasPrefix(l, "#") {
		return
	}
	if m := makeTargetRE.FindStringSubmatch(l); m != nil {
		for _, t := range strings.Fields(m[1]) {
			d.standalone(runnerMake, t, fmt.Sprintf("%s:%d", file, line))
		}
	}
}

func (d *discovery) packageScripts() error {
	b, err := d.read("package.json")
	if err != nil || b == nil {
		return err
	}
	top := topMapping(b) // JSON is YAML: the node carries line numbers
	if top == nil {
		d.notPlaced("package.json:1", "", "package.json does not parse as an object")
		return nil
	}
	scripts := get(top, "scripts")
	if scripts == nil || scripts.Kind != yaml.MappingNode {
		return nil
	}
	runner := runnerNPM
	for _, lock := range []struct{ file, runner string }{{"pnpm-lock.yaml", "pnpm"}, {"yarn.lock", "yarn"}} {
		if d.exists(lock.file) {
			runner = lock.runner
			break
		}
	}
	for i := 0; i+1 < len(scripts.Content); i += 2 {
		k := scripts.Content[i]
		d.standalone(runner, k.Value, fmt.Sprintf("package.json:%d", k.Line))
	}
	return nil
}

func (d *discovery) standalone(runner, target, src string) {
	if !safeTargetRE.MatchString(target) {
		return
	}
	cat, ok := targetCategory(target)
	if !ok {
		return
	}
	kind := runnerMake
	if runner != runnerMake {
		kind = "package"
	}
	if d.invoked[kind+" "+target] {
		return // CI calls it, so it is already transposed
	}
	cmd := runner + " " + target
	if runner != runnerMake {
		cmd = runner + " run " + target
		if target == targetTest {
			cmd = runner + " test"
		}
	}
	d.rep.Standalone = append(d.rep.Standalone, Target{Command: cmd, Source: src, Goal: goalOf(d.reg, runner, cat)})
}
