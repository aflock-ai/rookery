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

package main

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

// TestTheReleaseLinksTheAgentSessionAttestor: package main links what the
// release links, so `cilock agent event` has the attestor it signs with. The
// cli package's own signing test imports the plugin itself and cannot see a
// release that leaves it out.
func TestTheReleaseLinksTheAgentSessionAttestor(t *testing.T) {
	if _, ok := attestation.FactoryByName("agent-session"); !ok {
		t.Fatal("the cilock binary does not register the agent-session attestor")
	}
}
