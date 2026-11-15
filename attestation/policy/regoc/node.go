// Package regoc evaluates Rego policies by interpreting the plan IR that OPA's
// public compile API emits (compile.TargetPlan), instead of running topdown.
// The interpreter reads evidence through the Node interface, so a policy that
// touches one field of a large attestor never converts the rest of it.
//
// topdown stays the reference engine and the permanent fallback: Supports
// reports conservatively whether a compiled policy uses only IR statements and
// builtins this package implements.
package regoc

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"

	"github.com/open-policy-agent/opa/v1/util"
)

// Kind is the JSON kind of a Node.
type Kind uint8

// Node kinds.
const (
	KindNull Kind = iota
	KindBool
	KindNumber
	KindString
	KindArray
	KindObject
)

// Node is an immutable view of one JSON value. The evidence tape (lane index)
// implements it; MapInput adapts today's decoded generic JSON.
type Node interface {
	Kind() Kind
	// Get returns an object member.
	Get(key string) (Node, bool)
	// Len is the member count of an object or array, 0 otherwise.
	Len() int
	// At returns array element i.
	At(i int) Node
	// Keys yields object keys in ascending byte order (the order OPA iterates
	// an object in), stopping when yield returns false.
	Keys(yield func(string) bool)
	// Scalar returns string, json.Number, bool or nil for scalar kinds.
	Scalar() (any, bool)
	// Materialize returns the generic Go value (map[string]any, []any, string,
	// json.Number, bool, nil) for builtins and for the topdown fallback.
	Materialize() any
}

// MapInput wraps a decoded generic JSON value (json.Number numbers) as a Node.
func MapInput(v any) Node { return mapNode{normalize(v)} }

type mapNode struct{ v any }

// normalize maps Go numeric types and non-JSON types onto the JSON set so Kind
// never panics. Anything exotic goes through the same round trip topdown
// applies to rego.Input.
func normalize(v any) any {
	switch x := v.(type) {
	case nil, bool, string, json.Number, map[string]any, []any:
		return v
	case float64:
		return json.Number(strconv.FormatFloat(x, 'g', -1, 64))
	case float32:
		return json.Number(strconv.FormatFloat(float64(x), 'g', -1, 32))
	case int:
		return json.Number(strconv.Itoa(x))
	case int64:
		return json.Number(strconv.FormatInt(x, 10))
	case int32:
		return json.Number(strconv.FormatInt(int64(x), 10))
	case uint64:
		return json.Number(strconv.FormatUint(x, 10))
	default:
		var out any
		if err := util.RoundTrip(&x); err != nil {
			panic(fmt.Sprintf("regoc: cannot normalize %T: %v", v, err))
		}
		out = x
		if _, again := out.(map[string]any); again {
			return out
		}
		return normalize(out)
	}
}

func (n mapNode) Kind() Kind {
	switch n.v.(type) {
	case nil:
		return KindNull
	case bool:
		return KindBool
	case string:
		return KindString
	case json.Number:
		return KindNumber
	case []any:
		return KindArray
	default:
		return KindObject
	}
}

func (n mapNode) Get(key string) (Node, bool) {
	m, ok := n.v.(map[string]any)
	if !ok {
		return nil, false
	}
	c, ok := m[key]
	if !ok {
		return nil, false
	}
	return mapNode{normalize(c)}, true
}

func (n mapNode) Len() int {
	switch x := n.v.(type) {
	case map[string]any:
		return len(x)
	case []any:
		return len(x)
	}
	return 0
}

func (n mapNode) At(i int) Node {
	a, _ := n.v.([]any)
	return mapNode{normalize(a[i])}
}

func (n mapNode) Keys(yield func(string) bool) {
	m, _ := n.v.(map[string]any)
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		if !yield(k) {
			return
		}
	}
}

func (n mapNode) Scalar() (any, bool) {
	switch n.v.(type) {
	case nil, bool, string, json.Number:
		return n.v, true
	}
	return nil, false
}

func (n mapNode) Materialize() any { return n.v }
