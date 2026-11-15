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
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

// The page-fault switch (CILOCK_PAGEFAULT_INPUT) is decided before the eval
// backend seam. With the router on topdown only, lazy and strict must return
// the same verdict, so routing the strict path through the seam changed nothing
// for the lazy one.
func TestLazySwitchVerdictMatchesStrictThroughTheSeam(t *testing.T) {
	defer lazyInputEnabled.Store(false)
	require.Equal(t, "topdown", regoBackends.backends[0].Name())
	require.Len(t, regoBackends.backends, 1)

	policies := map[string]string{
		"admit":           "package p\ndeny[m] { input.exitcode != 0; m := \"bad\" }\n",
		"deny":            "package p\ndeny[m] { input.exitcode == 0; m := \"bad\" }\n",
		"missing field":   "package p\ndeny[m] { input.nope.x == 1; m := \"bad\" }\n",
		"with input path": "package p\ndeny[m] { x := input.exitcode with input.exitcode as 5; x == 5; m := \"bad\" }\n",
	}
	for name, mod := range policies {
		t.Run(name, func(t *testing.T) {
			run := func(lazy bool) error {
				lazyInputEnabled.Store(lazy)
				return EvaluateRegoPolicy(attestation.NewRawAttestation("x", json.RawMessage(`{"exitcode":0}`)), []RegoPolicy{{Name: "p", Module: []byte(mod)}})
			}
			strict, lazy := run(false), run(true)
			require.Equal(t, strict == nil, lazy == nil, "strict=%v lazy=%v", strict, lazy)
			if strict != nil {
				require.Equal(t, strict.Error(), lazy.Error())
			}
		})
	}
}
