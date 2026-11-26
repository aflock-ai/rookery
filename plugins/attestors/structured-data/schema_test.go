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

package structureddata

import (
	"encoding/json"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

// #23042 (from #22987): Schema() constrains v0.2's timeVerified to what Attest signs, RFC 3339 in UTC to the
// second, so a schema-checked consumer refuses any other spelling. The constraint must admit the value a real
// run writes and refuse offsets, fractions and bare dates.
func TestSchemaConstrainsTimeVerifiedToRFC3339UTCSeconds(t *testing.T) {
	raw, err := json.Marshal(New().Schema())
	require.NoError(t, err)
	var doc struct {
		Defs map[string]struct {
			Properties map[string]json.RawMessage `json:"properties"` // a property may be the schema "true"
		} `json:"$defs"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	prop, ok := doc.Defs["Attestor"].Properties["timeVerified"]
	require.True(t, ok, "schema has no Attestor.timeVerified: %s", raw)
	var tv struct {
		Type    string `json:"type"`
		Format  string `json:"format"`
		Pattern string `json:"pattern"`
	}
	require.NoError(t, json.Unmarshal(prop, &tv))
	require.Equal(t, "string", tv.Type)
	require.Equal(t, "date-time", tv.Format)
	require.NotEmpty(t, tv.Pattern, "date-time alone admits offsets and fractions Attest never signs")
	re := regexp.MustCompile(tv.Pattern)

	a, _ := attestOne(t, true)
	require.Regexp(t, re, a.TimeVerified, "the value a real run signs")
	for _, bad := range []string{"2026-11-26T10:00:00+01:00", "2026-11-26T10:00:00.5Z", "2026-11-26", "2026-11-26T10:00:00Z\n", "x2026-11-26T10:00:00Z"} {
		require.NotRegexp(t, re, bad)
	}
}
