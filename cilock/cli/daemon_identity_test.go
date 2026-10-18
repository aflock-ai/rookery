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

package cli

import (
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

func jsonKeys(t *testing.T, v any) map[string]bool {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for k := range m {
		keys[k] = true
	}
	return keys
}

// TestDaemonIdentityToolCarriesWhoamiFields: the MCP identity tool and
// `cilock whoami` under the daemon answer the same question, so every field
// whoami prints is in identity, under the same name, and the session they
// report is the same string.
func TestDaemonIdentityToolCarriesWhoamiFields(t *testing.T) {
	identity := jsonKeys(t, cilockd.IdentityReply{})
	for k := range jsonKeys(t, daemonWhoamiJSON{}) {
		if !identity[k] {
			t.Errorf("whoami field %q is not in the identity tool's reply", k)
		}
	}
	if sessionNotVisible != cilockd.SessionNotVisible {
		t.Errorf("whoami says session %q, identity says %q", sessionNotVisible, cilockd.SessionNotVisible)
	}
}
