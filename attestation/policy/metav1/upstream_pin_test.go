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

package metav1_test

import (
	"encoding/json"
	"os"
	"testing"

	"golang.org/x/mod/modfile"
)

// TestForkMatchesThePinnedUpstreamVersion is the bump ratchet. parity_test.go
// compares the fork against whatever apimachinery this module's go.mod
// selects, so a bump re-runs parity on its own; this test makes the bump also
// name the version the fork was last reviewed against, so a change upstream
// to the Time encoding is read before UPSTREAM.json moves.
func TestForkMatchesThePinnedUpstreamVersion(t *testing.T) {
	raw, err := os.ReadFile("UPSTREAM.json")
	if err != nil {
		t.Fatal(err)
	}
	var pin struct {
		Module  string `json:"module"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &pin); err != nil {
		t.Fatal(err)
	}
	if pin.Module != "k8s.io/apimachinery" || pin.Version == "" {
		t.Fatalf("UPSTREAM.json is incomplete: %+v", pin)
	}
	gomod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	f, err := modfile.Parse("go.mod", gomod, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range f.Require {
		if r.Mod.Path != pin.Module {
			continue
		}
		if r.Mod.Version != pin.Version {
			t.Errorf("go.mod selects %s %s but policy/metav1 was forked from %s: diff pkg/apis/meta/v1/time.go between the two, port any change to the JSON encoding, then update UPSTREAM.json",
				pin.Module, r.Mod.Version, pin.Version)
		}
		return
	}
	t.Errorf("go.mod does not require %s; the parity tests need it", pin.Module)
}
