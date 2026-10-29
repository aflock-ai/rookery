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

package commandrun

import (
	"slices"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

// W1 2026-10-29: every Go and crates.io trace (80 of 80) carried
// products-unverified, and on consul all 11,445 of them were GOCACHE files the
// product attestor excluded as cache (productsExcludedByPattern **/.cache/**:
// 11445). A file that is not in the signed product set says nothing about
// whether the signed products were written by the run (H10): the unproven
// products are the candidates the product attestor kept, in either key form
// it uses (absolute in trace mode, workdir-relative in walk mode).
func TestSignedUnprovenProducts(t *testing.T) {
	unproven := []string{"/root/.cache/go-build/00/0002-d", "/work/bin/app", "rel/out.o", "/work/gone"}
	products := map[string]attestation.Product{"/work/bin/app": {}, "rel/out.o": {}}
	got := signedUnprovenProducts(unproven, products, true, "/work")
	if want := []string{"/work/bin/app", "rel/out.o"}; !slices.Equal(got, want) {
		t.Errorf("with a product set: %v, want %v", got, want)
	}
	walk := map[string]attestation.Product{"bin/app": {}}
	if got := signedUnprovenProducts([]string{"/work/bin/app", "/work/other"}, walk, true, "/work"); !slices.Equal(got, []string{"/work/bin/app"}) {
		t.Errorf("workdir-relative product keys: %v", got)
	}
	// No product attestor completed: nothing says which candidates were
	// dropped, so every one stays (never under-report).
	if got := signedUnprovenProducts(unproven, nil, false, "/work"); !slices.Equal(got, unproven) {
		t.Errorf("without a product attestor: %v, want all %v", got, unproven)
	}
}
