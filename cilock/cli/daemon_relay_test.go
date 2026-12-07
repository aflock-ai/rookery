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
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

// TestDaemonRelaysToTheInstalledPlatformOnly: the daemon `_serve` builds
// relays hosted tools to the installed platform's /mcp, canonicalised, and
// to nothing a caller names; no command tool sits in the routed namespace
// (Handler refuses one), so the real command tree builds.
func TestDaemonRelaysToTheInstalledPlatformOnly(t *testing.T) {
	cfg, err := daemonConfig(nil, "https://Platform.Example:443/", "test")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Hosted == nil || cfg.Hosted.Endpoint != "https://platform.example/mcp" || cfg.Hosted.Client != nil {
		t.Fatalf("relay %+v", cfg.Hosted)
	}
	if _, err := cilockd.Handler(cfg); err != nil {
		t.Fatalf("the real command tree collides with the routed namespace: %v", err)
	}
}
