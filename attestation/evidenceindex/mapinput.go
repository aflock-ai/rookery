package evidenceindex

import (
	"encoding/json"
	"sort"
)

// MapInput wraps today's generic decoded value (map[string]any, []any,
// string, json.Number, bool, nil) so it can be walked through Node exactly
// like a tape. Numeric Go types other than json.Number report KindNumber.
// Materialize returns the wrapped value itself, uncopied.
func MapInput(v any) Node { return mapNode{v} }

type mapNode struct{ v any }

func (n mapNode) Kind() Kind {
	switch n.v.(type) {
	case map[string]any:
		return KindObject
	case []any:
		return KindArray
	case string:
		return KindString
	case bool:
		return KindBool
	case nil:
		return KindNull
	}
	return KindNumber
}

func (n mapNode) Get(key string) (Node, bool) {
	if m, ok := n.v.(map[string]any); ok {
		if c, ok := m[key]; ok {
			return mapNode{c}, true
		}
	}
	return nil, false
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
	if a, ok := n.v.([]any); ok && i >= 0 && i < len(a) {
		return mapNode{a[i]}
	}
	return nil
}

func (n mapNode) Keys(yield func(string) bool) {
	m, ok := n.v.(map[string]any)
	if !ok {
		return
	}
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
	case map[string]any, []any:
		return nil, false
	}
	return n.v, true
}

func (n mapNode) Materialize() any { return n.v }

var _ = json.Number("")
