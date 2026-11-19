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

// jade:ring local

package actionsjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// values are the shapes cilock encodes: strings in values, keys, arrays,
// with the marker at a string's start, end, repeated, and next to escapes.
var values = []any{
	"##[set-output]x",
	"deny: ##[error]forged",
	"###[x] ####[y] #[z] ##",
	"\\##[after-a-backslash",
	"\"##[after-a-quote",
	"##\n[split by a newline",
	map[string]any{"##[key]": []any{"##[", "##[[", "a##[b##[c", 1.5, true, nil}},
	[]string{"plain", "[]", "#", "##", "[##]"},
}

func TestEscapeRoundTripsAndRemovesMarker(t *testing.T) {
	for _, indent := range []bool{false, true} {
		for _, v := range values {
			plain := encode(t, v, indent)
			escaped := Escape(plain)
			assert.NotContains(t, string(escaped), "##[", "%s", plain)
			assertSameValue(t, plain, escaped)
		}
	}
}

func TestEscapeLeavesOtherOutputUnchanged(t *testing.T) {
	for _, v := range []any{"plain", map[string]any{"a": []int{1, 2}}, "#[x] # [y] ##", []string{"[##]"}} {
		plain := encode(t, v, true)
		assert.Equal(t, plain, Escape(plain))
		var buf bytes.Buffer
		_, err := NewWriter(&buf).Write(plain)
		require.NoError(t, err)
		assert.Equal(t, plain, buf.Bytes())
	}
}

// The writer gives the same bytes as Escape however the encoded value is
// split across Write calls, including between `##` and `[`.
func TestWriterMatchesEscapeAcrossSplits(t *testing.T) {
	for _, v := range values {
		plain := encode(t, v, true)
		want := Escape(plain)
		for size := 1; size <= len(plain); size++ {
			var buf bytes.Buffer
			w := NewWriter(&buf)
			for i := 0; i < len(plain); i += size {
				n, err := w.Write(plain[i:min(i+size, len(plain))])
				require.NoError(t, err)
				require.Equal(t, min(size, len(plain)-i), n)
			}
			require.Equal(t, string(want), buf.String(), "chunk size %d", size)
		}
	}
}

// shortWriter accepts the first limit bytes, then fails.
type shortWriter struct {
	buf   bytes.Buffer
	limit int
}

var errFull = errors.New("full")

func (s *shortWriter) Write(p []byte) (int, error) {
	room := s.limit - s.buf.Len()
	if room >= len(p) {
		return s.buf.Write(p)
	}
	_, _ = s.buf.Write(p[:max(room, 0)])
	return max(room, 0), errFull
}

// A caller that retries p[n:] after a short write, against the same
// destination, gets Escape(p): nothing duplicated, nothing lost, including
// when the write stopped inside an escape.
func TestWriterShortWriteRetryContinuesStream(t *testing.T) {
	for _, v := range values {
		plain := encode(t, v, false)
		want := Escape(plain)
		for limit := 0; limit < len(want); limit++ {
			dst := &shortWriter{limit: limit}
			w := NewWriter(dst)
			n, err := w.Write(plain)
			require.ErrorIs(t, err, errFull)
			require.Equal(t, string(want[:limit]), dst.buf.String())
			// n counts every input byte any of whose escaped form landed.
			require.GreaterOrEqual(t, len(Escape(plain[:n])), limit)
			if n > 0 {
				require.Less(t, len(Escape(plain[:n-1])), limit, "limit %d", limit)
			}
			// A second failure before anything lands leaves the stream alone.
			m, err := w.Write(plain[n:])
			require.ErrorIs(t, err, errFull)
			require.Zero(t, m)
			dst.limit = len(want)
			m, err = w.Write(plain[n:])
			require.NoError(t, err)
			require.Equal(t, len(plain)-n, m)
			require.Equal(t, string(want), dst.buf.String(), "limit %d", limit)
		}
	}
}

// json.Encoder over the writer, as the cli uses it.
func TestEncoderOverWriter(t *testing.T) {
	var buf bytes.Buffer
	enc := json.NewEncoder(NewWriter(&buf))
	enc.SetIndent("", "  ")
	in := map[string]string{"reason": "policy was denied due to: ##[set-output]x"}
	require.NoError(t, enc.Encode(in))
	assert.NotContains(t, buf.String(), "##[")
	assert.Contains(t, buf.String(), `##\u005bset-output]x`)
	var out map[string]string
	require.NoError(t, json.Unmarshal(buf.Bytes(), &out))
	assert.Equal(t, in, out)
}

func encode(t *testing.T, v any, indent bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	if indent {
		enc.SetIndent("", "  ")
	}
	require.NoError(t, enc.Encode(v))
	return buf.Bytes()
}

func assertSameValue(t *testing.T, plain, escaped []byte) {
	t.Helper()
	var a, b any
	require.NoError(t, json.Unmarshal(plain, &a))
	require.NoError(t, json.Unmarshal(escaped, &b), "%s", escaped)
	assert.Equal(t, a, b)
	// Byte-identical strings, not just equal after any normalisation.
	ra, err := json.Marshal(a)
	require.NoError(t, err)
	rb, err := json.Marshal(b)
	require.NoError(t, err)
	assert.Equal(t, ra, rb)
}
