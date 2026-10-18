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

package cli

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

// daemonMCPClassJSON is the one reviewed table of what cilockd serves at
// launch (v5.0.0, D0-D2: verified caller identity, no signing, no
// credential), keyed by command path. Each row was decided from the
// command's code, cited in its reason, not from its name
// (docs/design/cilockd/cilockd-mcp-parity.md §3). A live row also reviews
// every argument: allow is what a call may set, refuse what would sign, write
// the caller's filesystem, or use a credential. TestMCPParity_* fails when a
// command, or a flag of a live command, is missing here.
//
// It is data, kept as JSON so a reviewer reads one table and so the command
// and flag names in it are not Go string literals scattered through package
// cli. Every live call runs in a private, empty HOME and CILOCK_STATE_DIR
// (daemonToolEnv), so "reads no credential" holds even for code paths that
// look one up: there is nothing to find, and nothing written outlives the call.
//
//go:embed daemon_mcp_class.json
var daemonMCPClassJSON []byte

// mcpToolClasses parses the table. An unknown member is an error, so a typo
// in a row is never read as a missing allow list. The CLI never calls this;
// only the daemon's tool set and its tests do.
func mcpToolClasses() (map[string]mcptools.Entry, error) {
	var m map[string]mcptools.Entry
	dec := json.NewDecoder(bytes.NewReader(daemonMCPClassJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("daemon_mcp_class.json: %w", err)
	}
	return m, nil
}
