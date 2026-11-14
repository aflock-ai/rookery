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
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

func TestPageFaultContextSumNamesContentWithoutForcingIt(t *testing.T) {
	lvAllLazy(t)
	b1, d1 := lvCompanion(30, "one")
	b2, d2 := lvCompanion(31, "two")
	ctxFor := func(light bool, d string, comp []byte, image string, stats *lazyStats) map[string]interface{} {
		results := map[string]StepResult{"build": {Passed: []PassedCollection{
			lvPassed("a", "build", []attestation.CollectionAttestation{lvSkelAtt(d, light, ""), lvRaw("image", image)}, comp)}}}
		ctx, err := lvLazyOnly([]string{"build"}, results, stats)
		require.NoError(t, err)
		return ctx
	}
	stats := &lazyStats{}
	base, ok := lazyContextSum(ctxFor(true, d1, b1, `{"id":"x"}`, stats))
	require.True(t, ok)
	require.Zero(t, stats.Faults(), "hashing the context must not hydrate or marshal the trace")

	again, _ := lazyContextSum(ctxFor(true, d1, b1, `{"id":"x"}`, nil))
	require.Equal(t, base, again, "equal evidence, equal key")

	other, _ := lazyContextSum(ctxFor(true, d2, b2, `{"id":"x"}`, nil))
	require.NotEqual(t, base, other, "a different trace is a different key")
	otherImg, _ := lazyContextSum(ctxFor(true, d1, b1, `{"id":"y"}`, nil))
	require.NotEqual(t, base, otherImg, "a different light claim is a different key")

	// A raw body: big members are hashed by content, so one byte of a heavy
	// member moves the key.
	raw := func(v string) map[string]interface{} {
		results := map[string]StepResult{"build": {Passed: []PassedCollection{lvPassed("a", "build", []attestation.CollectionAttestation{lvRaw("t", `{"big":["`+v+`"],"s":"x"}`)})}}}
		ctx, err := lvLazyOnly([]string{"build"}, results, nil)
		require.NoError(t, err)
		return ctx
	}
	r1, _ := lazyContextSum(raw("aaaa"))
	r2, _ := lazyContextSum(raw("aaab"))
	require.NotEqual(t, r1, r2)

	// A context with no placeholder keeps the caller's existing hash.
	saved := lazyViewThreshold
	lazyViewThreshold = 1 << 20
	defer func() { lazyViewThreshold = saved }()
	_, ok = lazyContextSum(raw("aaaa"))
	require.False(t, ok)
}
