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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/open-policy-agent/opa/ast"
)

// A policy catalog is the sidecar a release may publish beside its policy
// (judge docs/design/planned/pushgate-refusal-codes.md, section 3.2 and
// Decided 3): the codes its rego denies may emit, each with the parameter
// names it may carry. Pushgate reads it again, all or nothing, to render a
// denial under its code (jade/factory/edge/git/stepdenials.js
// readPolicyCatalog). ParsePolicyCatalog applies the same bounds, so a
// catalog that passes here is one the gate reads whole.

// MaxPolicyCatalogBytes is the platform's bound on a catalog
// (judge-api maxPolicyCatalogBytes).
const MaxPolicyCatalogBytes = 64 << 10

// maxCatalogCodes and maxCatalogParams are the gate's bounds
// (stepdenials.js MAX_CATALOG_CODES, MAX_PARAMS).
const (
	maxCatalogCodes  = 256
	maxCatalogParams = 8
)

// PolicyCatalog is a parsed catalog.
type PolicyCatalog struct {
	Namespace string                 `json:"namespace"`
	Codes     map[string]CatalogCode `json:"codes"`
}

// CatalogCode is one declared code. Params is the closed list of parameter
// names a deny emitting the code may carry. The display fields are carried
// through and not interpreted here. There is no command field: a catalog never
// carries a command (section 3.2, "Trust boundary"), and an unknown field,
// such as one, refuses the catalog.
type CatalogCode struct {
	Params       []string            `json:"params"`
	Title        string              `json:"title,omitempty"`
	Message      string              `json:"message,omitempty"`
	Actor        string              `json:"actor,omitempty"`
	RetrySameSHA *bool               `json:"retry_same_sha,omitempty"`
	Doc          string              `json:"doc,omitempty"`
	Remediation  *CatalogRemediation `json:"remediation,omitempty"`
}

// CatalogRemediation names an action in Pushgate's action registry and its
// args; the registry owns the argv, so there is no command field, and the
// strict decoder refuses one here as anywhere else in the catalog.
type CatalogRemediation struct {
	Actor  string            `json:"actor,omitempty"`
	Action string            `json:"action"`
	Args   map[string]string `json:"args,omitempty"`
}

// ParsePolicyCatalog reads a catalog strictly: exactly one JSON object with
// no unknown field, a namespace and every code in the gate's code pattern,
// every code inside the namespace, and every param a parameter name. Any miss
// is an error; there is no partial catalog.
func ParsePolicyCatalog(raw []byte) (*PolicyCatalog, error) {
	if len(raw) > MaxPolicyCatalogBytes {
		return nil, fmt.Errorf("policy catalog is %d bytes, over the %d the platform accepts", len(raw), MaxPolicyCatalogBytes)
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return nil, fmt.Errorf("policy catalog is not one catalog object: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c PolicyCatalog
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("policy catalog is not one catalog object: %w", err)
	}
	// More() reports false before a stray closing delimiter, so the second
	// Decode must find the end of input.
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return nil, errors.New("policy catalog has data after its one object")
	}
	if !denialCodeRe.MatchString(c.Namespace) {
		return nil, fmt.Errorf("policy catalog namespace %q is not a lower-case code name", c.Namespace)
	}
	if len(c.Codes) == 0 {
		return nil, errors.New("policy catalog declares no codes")
	}
	if len(c.Codes) > maxCatalogCodes {
		return nil, fmt.Errorf("policy catalog declares %d codes, over the %d Pushgate reads", len(c.Codes), maxCatalogCodes)
	}
	for code, entry := range c.Codes {
		if err := checkCatalogCode(c.Namespace, code, entry); err != nil {
			return nil, err
		}
	}
	if err := exactFieldNames(raw); err != nil {
		return nil, err
	}
	return &c, nil
}

// checkCatalogCode holds one declared code to the gate's reading: inside the
// namespace, with a params list of at most maxCatalogParams parameter names.
func checkCatalogCode(namespace, code string, entry CatalogCode) error {
	if !denialCodeRe.MatchString(code) || !strings.HasPrefix(code, namespace+"/") {
		return fmt.Errorf("policy catalog code %q is not a code in namespace %q (%s/<code>)", code, namespace, namespace)
	}
	if entry.Params == nil {
		return fmt.Errorf("policy catalog code %q has no params list; write \"params\": [] for none", code)
	}
	if len(entry.Params) > maxCatalogParams {
		return fmt.Errorf("policy catalog code %q lists %d params, over %d", code, len(entry.Params), maxCatalogParams)
	}
	for _, p := range entry.Params {
		if !denialParamRe.MatchString(p) {
			return fmt.Errorf("policy catalog code %q param %q is not a parameter name", code, p)
		}
	}
	return nil
}

// paramsKey is the field naming parameters, in a catalog entry and a deny object.
const paramsKey = "params"

// The exact field names at each level. Go's decoder matches a field name
// case-insensitively (Namespace for namespace); the gate's JSON.parse reads
// only the exact name, so it would see another catalog.
var (
	catalogFields     = []string{"namespace", "codes"}
	codeFields        = []string{paramsKey, "title", "message", "actor", "retry_same_sha", "doc", "remediation"}
	remediationFields = []string{"actor", "action", "args"}
)

// exactFieldNames refuses a catalog with a field name not spelled exactly as
// one of its level's fields. The strict decode has already refused unknown
// names, so what remains is casing.
func exactFieldNames(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return err
	}
	if err := onlyFields("catalog", top, catalogFields); err != nil {
		return err
	}
	var codes map[string]map[string]json.RawMessage
	if err := json.Unmarshal(top["codes"], &codes); err != nil {
		return err
	}
	for code, entry := range codes {
		if err := onlyFields("code "+code, entry, codeFields); err != nil {
			return err
		}
		rem, ok := entry["remediation"]
		if !ok {
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(rem, &fields); err != nil {
			return err
		}
		if err := onlyFields("code "+code+" remediation", fields, remediationFields); err != nil {
			return err
		}
	}
	return nil
}

func onlyFields(where string, obj map[string]json.RawMessage, allowed []string) error {
	for name := range obj {
		if !slices.Contains(allowed, name) {
			return fmt.Errorf("policy catalog %s: field %q is not spelled as one of %q", where, name, allowed)
		}
	}
	return nil
}

// rejectDuplicateKeys refuses a JSON object, at any depth, that names one key
// twice. Go's decoder merges or overwrites a repeat where JavaScript's
// JSON.parse keeps the last, so the gate could read a different catalog than
// the one checked here.
func rejectDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	return walkJSONValue(dec)
}

func walkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		return walkJSONObject(dec)
	case '[':
		for dec.More() {
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	}
	return nil
}

func walkJSONObject(dec *json.Decoder) error {
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		// Go's decoder matches field names case-insensitively, so codes and
		// Codes would merge; the gate reads only the exact key.
		key = strings.ToLower(key)
		if seen[key] {
			return fmt.Errorf("key %q appears twice in one object", key)
		}
		seen[key] = true
		if err := walkJSONValue(dec); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

// CatalogConformance is what CheckCatalogConformance found. Errors refuse a
// publish; Unused are catalog codes no deny emits, reported and not refused.
type CatalogConformance struct {
	Errors []string
	Unused []string
}

// CheckCatalogConformance checks every rego module of p (each step's
// attestations and each external attestation) against catalog, as section 3.2
// requires of a release that declares one: each deny element must be visible
// in the rule as a string or as an object literal whose code is a string
// literal the catalog declares and whose params are an object literal with
// literal keys the catalog lists for that code. A deny whose shape is computed
// at runtime is an error, because nothing before evaluation can say what code
// it emits. A module that does not parse is an error.
func CheckCatalogConformance(p Policy, catalog *PolicyCatalog) CatalogConformance {
	c := &conformance{catalog: catalog, used: map[string]bool{}}
	for _, name := range slices.Sorted(maps.Keys(p.Steps)) {
		for i, a := range p.Steps[name].Attestations {
			c.checkSet(fmt.Sprintf("step %q attestation %d", name, i), a.RegoPolicies)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(p.ExternalAttestations)) {
		c.checkSet(fmt.Sprintf("external attestation %q", name), p.ExternalAttestations[name].RegoPolicies)
	}
	for code := range catalog.Codes {
		if !c.used[code] {
			c.out.Unused = append(c.out.Unused, code)
		}
	}
	sort.Strings(c.out.Unused)
	return c.out
}

type conformance struct {
	catalog *PolicyCatalog
	used    map[string]bool
	out     CatalogConformance
}

func (c *conformance) fail(format string, args ...any) {
	c.out.Errors = append(c.out.Errors, fmt.Sprintf(format, args...))
}

// checkSet checks one attestation's modules, which the evaluator loads
// together, so a name one defines can shadow a builtin in another.
func (c *conformance) checkSet(where string, modules []RegoPolicy) {
	parsed := make([]*ast.Module, len(modules))
	for i, m := range modules {
		mod, err := ast.ParseModule(m.Name, string(m.Module))
		if err != nil || mod == nil {
			c.fail("%s, rego policy %q: does not parse, so its denies cannot be checked: %v", where, m.Name, err)
			continue
		}
		parsed[i] = mod
	}
	pkgNames := packageRuleNames(parsed)
	for i, mod := range parsed {
		if mod != nil {
			c.checkModule(fmt.Sprintf("%s, rego policy %q", where, modules[i].Name), mod, textBuiltins(mod, pkgNames))
		}
	}
}

func (c *conformance) checkModule(at string, mod *ast.Module, textCalls map[string]bool) {
	for _, top := range mod.Rules {
		if !isDenyRule(top) {
			continue
		}
		// Each else branch is its own head and body.
		for rule := top; rule != nil; rule = rule.Else {
			c.checkBranch(at, rule, textCalls)
		}
	}
}

func (c *conformance) checkBranch(at string, rule *ast.Rule, textCalls map[string]bool) {
	elems, problem := denyElements(rule)
	if problem != "" {
		c.fail("%s:%d: %s", at, rowOf(rule.Head.Value, rule), problem)
		return
	}
	for _, e := range elems {
		code, problem := checkDenyTerm(e, rule.Body, c.catalog, textCalls, 0)
		if problem != "" {
			c.fail("%s:%d: %s", at, rowOf(e, rule), problem)
		} else if code != "" {
			c.used[code] = true
		}
	}
}

// denyElements is each term one deny rule branch adds to the deny set: the
// key of a partial rule (`deny contains x`, `deny[x]`), or each element of a
// complete rule whose value is a literal array or set. Any other shape is a
// problem, since nothing before evaluation can list what it emits.
func denyElements(rule *ast.Rule) ([]*ast.Term, string) {
	if len(rule.Head.Ref()) != 1 {
		return nil, fmt.Sprintf("deny rule %s nests below deny; with a catalog, deny is a set rule", rule.Head.Ref())
	}
	if rule.Head.Key != nil {
		return []*ast.Term{rule.Head.Key}, ""
	}
	if rule.Head.Value == nil {
		return nil, "deny rule has no value"
	}
	switch v := rule.Head.Value.Value.(type) {
	case *ast.Array:
		var out []*ast.Term
		v.Foreach(func(t *ast.Term) { out = append(out, t) })
		return out, ""
	case ast.Set:
		return v.Slice(), ""
	}
	return nil, fmt.Sprintf("deny value %s is not a literal array or set", rule.Head.Value)
}

func rowOf(t *ast.Term, rule *ast.Rule) int {
	if t != nil && t.Location != nil {
		return t.Location.Row
	}
	if rule.Location != nil {
		return rule.Location.Row
	}
	return 0
}

// stringCalls are the builtins whose result is always a string, so a deny
// emitting one is a legacy text deny and carries no code.
var stringCalls = []string{"sprintf", "concat"}

// packageRuleNames is, per package path, the name of every rule and function
// any module of the set defines in it.
func packageRuleNames(set []*ast.Module) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, m := range set {
		if m == nil {
			continue
		}
		pkg := m.Package.Path.String()
		if out[pkg] == nil {
			out[pkg] = map[string]bool{}
		}
		for _, r := range m.Rules {
			if ref := r.Head.Ref(); len(ref) > 0 {
				out[pkg][ref[0].String()] = true
			}
		}
	}
	return out
}

// textBuiltins is stringCalls less any name mod's scope binds, which may
// shadow the builtin and return an object: a rule or function of its package
// (in any module of the set) and an import of mod itself (imports are
// file-scoped).
func textBuiltins(mod *ast.Module, pkgNames map[string]map[string]bool) map[string]bool {
	out := map[string]bool{}
	for _, name := range stringCalls {
		if !pkgNames[mod.Package.Path.String()][name] {
			out[name] = true
		}
	}
	for _, imp := range mod.Imports {
		delete(out, importName(imp))
	}
	return out
}

// importName is the name an import binds: its alias, else the last segment
// of its path.
func importName(imp *ast.Import) string {
	if imp.Alias != "" {
		return string(imp.Alias)
	}
	ref, ok := imp.Path.Value.(ast.Ref)
	if !ok || len(ref) == 0 {
		return imp.Path.String()
	}
	if s, ok := ref[len(ref)-1].Value.(ast.String); ok {
		return string(s)
	}
	return ref[len(ref)-1].String()
}

// checkDenyTerm returns the catalog code t emits ("" for a text deny), or a
// problem. A variable is followed to the one expression in the body that
// binds it.
func checkDenyTerm(t *ast.Term, body ast.Body, catalog *PolicyCatalog, textCalls map[string]bool, depth int) (string, string) {
	switch v := t.Value.(type) {
	case ast.String:
		return "", ""
	case ast.Call:
		if textCalls[v[0].String()] {
			return "", ""
		}
	case ast.Var:
		if bound := bindingOf(v, body); bound != nil && depth < 8 {
			return checkDenyTerm(bound, body, catalog, textCalls, depth+1)
		}
	case ast.Object:
		return checkDenyObject(v, catalog)
	}
	return "", fmt.Sprintf("deny element %s is computed at runtime; with a catalog, every deny is a string or a literal {\"code\": ..., \"params\": {...}} object", t)
}

// bindingOf is the term the body's one binding of v binds it to, or nil when
// there is none or more than one. `v := x` binds only its left side; `v = x`
// and `x = v` unify either way; a negated equality binds nothing.
func bindingOf(v ast.Var, body ast.Body) *ast.Term {
	var found *ast.Term
	n := 0
	for _, expr := range body {
		if t := boundBy(expr, v); t != nil {
			found, n = t, n+1
		}
	}
	if n != 1 {
		return nil
	}
	return found
}

// replacesTextBuiltin reports a `with` that replaces sprintf or concat, so the
// call it binds may not return text. `with input as ...` and data
// replacements change what the call reads, never what it returns.
func replacesTextBuiltin(expr *ast.Expr) bool {
	for _, w := range expr.With {
		if w.Target != nil && slices.Contains(stringCalls, w.Target.String()) {
			return true
		}
	}
	return false
}

func boundBy(expr *ast.Expr, v ast.Var) *ast.Term {
	if expr.Negated || replacesTextBuiltin(expr) || (!expr.IsAssignment() && !expr.IsEquality()) {
		return nil
	}
	l, r := expr.Operand(0), expr.Operand(1)
	if l == nil || r == nil {
		return nil
	}
	if l.Value.Compare(v) == 0 {
		return r
	}
	if expr.IsEquality() && r.Value.Compare(v) == 0 {
		return l
	}
	return nil
}

// checkDenyObject checks a literal deny object: only code and params, a
// literal code the catalog declares, and literal params it lists for it.
func checkDenyObject(obj ast.Object, catalog *PolicyCatalog) (string, string) {
	for _, k := range obj.Keys() {
		key, ok := k.Value.(ast.String)
		if !ok || (key != "code" && key != paramsKey) {
			return "", fmt.Sprintf("deny object key %s is not \"code\" or \"params\"", k)
		}
	}
	codeTerm := obj.Get(ast.StringTerm("code"))
	if codeTerm == nil {
		return "", "deny object has no code"
	}
	s, ok := codeTerm.Value.(ast.String)
	if !ok {
		return "", fmt.Sprintf("deny code %s is built at runtime; write the code as a literal string", codeTerm)
	}
	code := string(s)
	entry, ok := catalog.Codes[code]
	if !ok {
		return "", fmt.Sprintf("deny code %q is not declared in the catalog (namespace %q)", code, catalog.Namespace)
	}
	paramsTerm := obj.Get(ast.StringTerm(paramsKey))
	if paramsTerm == nil {
		return code, ""
	}
	params, ok := paramsTerm.Value.(ast.Object)
	if !ok {
		return "", fmt.Sprintf("deny params %s are built at runtime; write params as a literal object", paramsTerm)
	}
	for _, k := range params.Keys() {
		name, ok := k.Value.(ast.String)
		if !ok {
			return "", fmt.Sprintf("deny code %q param name %s is not a literal string", code, k)
		}
		if !slices.Contains(entry.Params, string(name)) {
			return "", fmt.Sprintf("deny code %q carries param %q the catalog does not list for it", code, string(name))
		}
	}
	return code, ""
}
