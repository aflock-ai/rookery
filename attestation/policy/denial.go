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

import (
	"fmt"
	"regexp"
)

// Denial is one structured deny a rego module emitted as
// {"code": <code>, "params": {<name>: <string>}}.
type Denial struct {
	Code   string
	Params map[string]string
}

// denialCodeRe is a namespaced, lower-case dotted code
// (judge-reviewed-push/review.unsigned): no spaces, quotes or line breaks, so a
// code can never forge a line of the text it is shown in.
var denialCodeRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,127}$`)

// denialParamRe is a parameter name.
var denialParamRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// asDenial reads one deny element as a Denial. It answers false for anything
// that is not exactly an object with a well-formed code and, optionally, a
// params object of string values; such an element still denies, as text only.
func asDenial(v interface{}) (Denial, bool) {
	m, ok := v.(map[string]interface{})
	if !ok {
		return Denial{}, false
	}
	for k := range m {
		if k != "code" && k != "params" {
			return Denial{}, false
		}
	}
	code, ok := m["code"].(string)
	if !ok || !denialCodeRe.MatchString(code) {
		return Denial{}, false
	}
	d := Denial{Code: code}
	raw, has := m["params"]
	if !has {
		return d, true
	}
	params, ok := raw.(map[string]interface{})
	if !ok {
		return Denial{}, false
	}
	for k, pv := range params {
		s, ok := pv.(string)
		if !ok || !denialParamRe.MatchString(k) {
			return Denial{}, false
		}
		if d.Params == nil {
			d.Params = make(map[string]string, len(params))
		}
		d.Params[k] = s
	}
	return d, true
}

// flattenDeny is every deny element's text, a non-string one by its %v form as
// before, and the well-formed Denials among them, both in deny order.
func flattenDeny(v []interface{}) ([]string, []Denial) {
	reasons := make([]string, 0, len(v))
	var denials []Denial
	for _, e := range v {
		if s, ok := e.(string); ok {
			reasons = append(reasons, s)
			continue
		}
		// Coerce a non-string element so a genuine deny still carries a
		// reason; never silently drop it.
		reasons = append(reasons, fmt.Sprintf("%v", e))
		if d, ok := asDenial(e); ok {
			denials = append(denials, d)
		}
	}
	return reasons, denials
}
