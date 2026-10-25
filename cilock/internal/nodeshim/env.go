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

// Package nodeshim is `cilock node shim`, the first process inside the
// agent's box: cilock-agent@<user>.service on Linux (plan
// docs/design/planned/alps2-linux-v5.md, sections 3.3 and 5.3), and the ES
// observer's child in a Mac's launchd job (macos-es-observer.md section
// 13.3). It measures the agent, reports it to the node, and execs it only
// after the node answers go. On Linux it execs the descriptor it measured,
// and every file it touches before exec goes through safefs; lint_test.go
// holds it to that. A Mac has no fexecve, so there it execs by path, only
// when no account but root or the node can change that path.
package nodeshim

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
)

// staleSessionKeyEnv is the retired G1 key-file variable. The shim strips
// it, so the agent never inherits a name `cilock run` would refuse; the
// session key now lives only in the node (alps2-node-signer.md section 7).
const staleSessionKeyEnv = "CILOCK_SESSION_KEY_FILE" //nolint:gosec // G101: a variable name, not a credential.

var launchID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// LaunchIDEnv and CollectionDirEnv tell the agent its launch and where to
// write its collection: <workspace>/.cilock/launches/<launch id>, owner-only.
const (
	LaunchIDEnv      = "CILOCK_LAUNCH_ID"
	CollectionDirEnv = "CILOCK_COLLECTION_DIR"
)

// maxExeBytes bounds what the shim will hash.
const maxExeBytes = 1 << 31

// EnvNamesDigest is SHA-256 over the sorted variable names, one per line.
func EnvNamesDigest(env []string) string {
	names := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		names = append(names, name)
	}
	sort.Strings(names)
	sum := sha256.Sum256([]byte(strings.Join(names, "\n")))
	return hex.EncodeToString(sum[:])
}

func without(env []string, name string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if !strings.HasPrefix(kv, name+"=") {
			out = append(out, kv)
		}
	}
	return out
}
