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

package workflow

import (
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// nested builds {"k":{"k":...{"k":"<leaf>"}...}} depth objects deep.
func nested(depth, leafBytes int) []byte {
	var b strings.Builder
	for i := 0; i < depth; i++ {
		b.WriteString(`{"k":`)
	}
	b.WriteString(`"` + strings.Repeat("x", leafBytes) + `"`)
	b.WriteString(strings.Repeat("}", depth))
	return []byte(b.String())
}

// The breakdown runs on a statement already refused for being too big, so it
// must cost about one pass over the attestor: a large leaf under many nested
// objects must not be decoded and copied once per level. 300 levels over a
// 1 MiB leaf is ~300 MiB of allocation when every level re-decodes its
// subtree; a single pass stays within a small multiple of the input.
func TestContributorMembersIsOnePassOverDeepNesting(t *testing.T) {
	const depth, leaf = 300, 1 << 20
	doc := nested(depth, leaf)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	members := contributorMembers(doc)
	runtime.ReadMemStats(&after)

	allocated := after.TotalAlloc - before.TotalAlloc
	require.Less(t, allocated, uint64(16*len(doc)), "allocated %d bytes for a %d byte attestor", allocated, len(doc))
	require.Len(t, members, MaxContributorMembers)
	require.Equal(t, "k.k", members[0].Name, "the outermost nested member is the largest")
	// k.k is the doc minus its two outer `{"k":` openers and their two `}`.
	require.Equal(t, len(doc)-2*len(`{"k":`)-2, members[0].Bytes)
	require.Equal(t, "k.k.k", members[1].Name)
}

// The single pass reports the same paths, sizes and list counts as walking
// the decoded tree would, skips lists' contents (no name to report) and
// top-level fields (those are Fields), and orders largest first.
func TestContributorMembersPathsSizesAndCounts(t *testing.T) {
	big := `"` + strings.Repeat("y", MemberReportBytes+1) + `"`
	list := `[` + big + `,` + big + `,{"inList":` + big + `}]`
	doc := `{"top":` + big + `, "summary": {"small": 1, "leaf": ` + big + `, "list": ` + list +
		`, "deeper": {"x": ` + big + `}}}`

	members := contributorMembers([]byte(doc))
	byName := map[string]StatementField{}
	for _, m := range members {
		byName[m.Name] = m
	}
	require.Equal(t, StatementField{Name: "summary.list", Bytes: len(list), Count: 3}, byName["summary.list"])
	require.Equal(t, StatementField{Name: "summary.leaf", Bytes: len(big), Count: -1}, byName["summary.leaf"])
	require.Equal(t, StatementField{Name: "summary.deeper.x", Bytes: len(big), Count: -1}, byName["summary.deeper.x"])
	require.Contains(t, byName, "summary.deeper")
	require.NotContains(t, byName, "top", "top-level fields are reported as Fields")
	require.NotContains(t, byName, "summary", "top-level fields are reported as Fields")
	require.NotContains(t, byName, "summary.small")
	for name := range byName {
		require.NotContains(t, name, "inList", "nothing inside a list is named")
	}
	require.Equal(t, "summary.list", members[0].Name)
	require.Len(t, members, 4)
}

// Equal-sized siblings tie at the cut. The final list is chosen from sizes
// and document order before any path is built, so a long shared prefix is
// copied MaxContributorMembers times, not once per tied sibling. Siblings are
// written in descending name order here, so picking by name after building
// every path (the old way) keeps the LAST ones in the document instead.
func TestContributorMembersPicksTiesInDocumentOrder(t *testing.T) {
	const siblings = 3 * MaxContributorMembers
	prefix := strings.Repeat("p", MaxMemberKeyBytes)
	leaf := `"` + strings.Repeat("z", MemberReportBytes+1) + `"`
	name := func(i int) string { return "s" + strconv.Itoa(1000+siblings-i) }
	var b strings.Builder
	b.WriteString(`{"top":{"` + prefix + `":{`)
	for i := 0; i < siblings; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"` + name(i) + `":` + leaf)
	}
	b.WriteString(`}}}`)

	members := contributorMembers([]byte(b.String()))
	require.Len(t, members, MaxContributorMembers)
	require.Equal(t, "top."+prefix, members[0].Name)
	got := map[string]bool{}
	for _, m := range members[1:] {
		got[m.Name] = true
	}
	for i := 0; i < MaxContributorMembers-1; i++ {
		require.True(t, got["top."+prefix+"."+name(i)], "the first tied siblings in the document are kept: %s", name(i))
	}
}

// A number encoding/json cannot fit in a float64 (1e400) is still valid JSON;
// it must not discard the whole breakdown.
func TestContributorMembersSurvivesHugeNumbers(t *testing.T) {
	big := `"` + strings.Repeat("y", MemberReportBytes+1) + `"`
	doc := `{"summary": {"n": 1e400, "leaf": ` + big + `}}`
	members := contributorMembers([]byte(doc))
	require.Len(t, members, 1)
	require.Equal(t, "summary.leaf", members[0].Name)
}

// Paths are joined with dots, so a key that itself holds a dot is quoted:
// {"summary":{"a.b":...}} and {"summary":{"a":{"b":...}}} must not both
// print as summary.a.b. Control characters and quotes are quoted the same way.
func TestContributorMembersQuotesKeysThatWouldMisreadAsPaths(t *testing.T) {
	big := `"` + strings.Repeat("y", MemberReportBytes+1) + `"`
	doc := `{"summary": {"a.b": ` + big + `, "c": {"d\nx": ` + big + `, "q\"": ` + big + `}}}`
	names := map[string]bool{}
	for _, m := range contributorMembers([]byte(doc)) {
		names[m.Name] = true
	}
	require.True(t, names[`summary."a.b"`], "got %v", names)
	require.True(t, names[`summary.c."d\nx"`], "got %v", names)
	require.True(t, names[`summary.c."q\""`], "got %v", names)
	require.True(t, names["summary.c"], "plain keys stay plain: %v", names)
}

// A huge key is shortened when rendered, so twenty results under one 1 MiB
// key cannot turn into twenty copies of it.
func TestContributorMembersShortensHugeKeys(t *testing.T) {
	key := strings.Repeat("k", 1<<20)
	leaf := `"` + strings.Repeat("z", MemberReportBytes+1) + `"`
	var b strings.Builder
	b.WriteString(`{"top":{"` + key + `":{`)
	for i := 0; i < MaxContributorMembers; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"s` + strconv.Itoa(i) + `":` + leaf)
	}
	b.WriteString(`}}}`)
	total := 0
	for _, m := range contributorMembers([]byte(b.String())) {
		total += len(m.Name)
		require.LessOrEqual(t, len(m.Name), 3*(MaxMemberKeyBytes+16), m.Name[:64])
	}
	require.Less(t, total, MaxContributorMembers*3*(MaxMemberKeyBytes+16))
	require.Contains(t, contributorMembers([]byte(b.String()))[0].Name, "\u2026\"")
}
