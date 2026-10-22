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
	"strings"
	"testing"
)

// TestURIAdmitsTenantNodes: a tenant-scoped constraint whose next segment is
// a glob, or names node, would match the tenant's ALPS 2 node IDs, which never
// sign evidence; one pinned to agents, another kind or no tenant does not.
func TestURIAdmitsTenantNodes(t *testing.T) {
	const tenant = "spiffe://platform.example/tenant/3f2a1b4c-5d6e-4f70-8a9b-0c1d2e3f4a5b/"
	for _, uri := range []string{tenant + "*", tenant + "node/*", tenant + "NODE/x", tenant + "n?de/*", tenant + "[an]*"} {
		if !uriAdmitsTenantNodes(uri) {
			t.Errorf("uriAdmitsTenantNodes(%q) = false", uri)
		}
	}
	for _, uri := range []string{tenant + "agent/*", tenant + "workload/node", "spiffe://platform.example/*", "https://example.com/tenant/x/*", tenant[:len(tenant)-1]} {
		if uriAdmitsTenantNodes(uri) {
			t.Errorf("uriAdmitsTenantNodes(%q) = true", uri)
		}
	}
}

func TestRootFunctionaryWarnsOnTenantNodes(t *testing.T) {
	var r ValidationResult
	validateRootFunctionaryConstraints("build", 0, &certConstraint{
		CommonName: "*",
		URIs:       []string{"spiffe://platform.example/tenant/3f2a1b4c-5d6e-4f70-8a9b-0c1d2e3f4a5b/*"},
	}, &r)
	if !strings.Contains(strings.Join(r.Warnings, "\n"), "ALPS 2 nodes") {
		t.Fatalf("no node warning: %v", r.Warnings)
	}
}
