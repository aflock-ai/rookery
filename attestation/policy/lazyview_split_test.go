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

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/open-policy-agent/opa/ast"
	"github.com/stretchr/testify/require"
)

// lvSplitSeeds are bodies chosen to break a hand-written scanner: braces and
// quotes inside strings, escapes, whitespace, duplicate keys, nesting, big
// numbers, unicode, empty and non-object values.
var lvSplitSeeds = []string{
	`{}`, ` { } `, `null`, `[]`, `"x"`, `7`, `true`,
	`{"a":1}`, ` {"a" : 1 , "b" : [ 1 , 2 ] } `,
	`{"a":"}{\"]["}`, `{"a\"b":"c\\","d":"é "}`,
	`{"a":1,"a":2}`, `{"a":{"b":{"c":[{"d":"}"}]}},"e":null}`,
	`{"n":12345678901234567890,"f":1.50,"e":1E2,"neg":-0,"big":1e309}`,
	`{"s":"<>& "}`, "{\"a\":\"\xff\"}",
	`{"":1}`, `{"a":[]}`, `{"a":{}}`, `{"a":"","b":""}`,
	`{"a":1`, `{"a":}`, `{"a" 1}`, `{a:1}`, `{"a":1,}`, `{"a":1}x`, ``,
}

func lvTopLevelObject(src []byte) bool {
	t := bytes.TrimLeft(src, " \t\r\n")
	return len(t) > 0 && t[0] == '{'
}

// lvCheckSplit holds splitObject and lazyBodyValue to the generic decode on src.
func lvCheckSplit(t *testing.T, src []byte) {
	t.Helper()
	if !json.Valid(src) {
		// The marshal that feeds the context is always valid JSON. For
		// anything else the scanner must not claim a split it cannot justify
		// beyond what the decoder accepts; it may refuse.
		return
	}
	members, ok := splitObject(src)
	if !lvTopLevelObject(src) {
		require.False(t, ok, "a non-object body must not split: %q", src)
	} else {
		require.True(t, ok, "a valid object body must split: %q", src)
		var want map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(src, &want))
		require.Len(t, members, len(want))
		for _, m := range members {
			w, found := want[m.key]
			require.True(t, found, "key %q", m.key)
			require.Equal(t, string(w), string(m.raw), "member %q of %q", m.key, src)
		}
	}

	saved := lazyViewThreshold
	lazyViewThreshold = 0
	defer func() { lazyViewThreshold = saved }()
	eager, eerr := decodeJSONValue(src)
	lazy, lerr := lazyBodyValue(src, nil)
	require.Equal(t, eerr == nil, lerr == nil)
	if eerr != nil {
		return
	}
	ev, err := ast.InterfaceToValue(eager)
	require.NoError(t, err)
	lv, err := lazyInputValue(lazy)
	require.NoError(t, err)
	require.Zero(t, ast.Compare(ev, lv), "src %q", src)
	// And through the strict conversion, which is what a whole-document read does.
	sv, err := ast.InterfaceToValue(lazy)
	require.NoError(t, err)
	require.Zero(t, ast.Compare(ev, sv), "src %q", src)
}

func TestPageFaultSplitObject(t *testing.T) {
	for _, s := range lvSplitSeeds {
		t.Run(s, func(t *testing.T) { lvCheckSplit(t, []byte(s)) })
	}
}

func FuzzPageFaultSplit(f *testing.F) {
	for _, s := range lvSplitSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) { lvCheckSplit(t, src) })
}
