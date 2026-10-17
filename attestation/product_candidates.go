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

package attestation

import (
	"maps"
	"slices"
)

// SortedProductPaths returns the keys of products in ascending order. Go
// randomizes map iteration, so an attestor that ranges over the products map
// to pick or record candidates signs different evidence from run to run on
// the same input (#13101). Walk this slice instead: an attestor that attests
// one report then takes the first valid candidate in path order, every run.
func SortedProductPaths(products map[string]Product) []string {
	return slices.Sorted(maps.Keys(products))
}
