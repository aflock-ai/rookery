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

package policy

import "fmt"

// A Rego shape is a deny module and a table of evidence variants (good, bad, field missing, null,
// wrong type), each with the verdict its construction fixes. A variant whose expected verdict rests
// on an intent the engine on main does not yet reach is tagged tagGap, so a hardening change that
// closes it shows as a flip toward the expectation and not as a surprise.

type synthRegoVar struct {
	Name   string
	Body   string
	Expect bool
	Tag    string
	Why    string
}

type synthRegoShape struct {
	ID      string
	Module  string
	Vars    []synthRegoVar
	Holdout bool
}

const synthPkg = "package synth\nimport future.keywords\n"

func synthV(name, body string, expect bool, tag, why string) synthRegoVar {
	return synthRegoVar{Name: name, Body: body, Expect: expect, Tag: tag, Why: why}
}

func synthShapeCases(sh synthRegoShape, split string) []synthCase {
	out := make([]synthCase, 0, len(sh.Vars))
	for _, va := range sh.Vars {
		c := synthOneStep(fmt.Sprintf("rego/%s/%s", sh.ID, va.Name), "rego/"+sh.ID, "rego-shape", va.Expect, va.Tag, va.Why,
			[]string{sh.Module}, va.Body)
		c.Split = split
		out = append(out, c)
	}
	return out
}
