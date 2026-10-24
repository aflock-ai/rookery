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

package nodeunit

import (
	"strings"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// SeatbeltProfile is the sandbox the darwin shim applies to itself before it
// execs the agent (launch-boundary-v5-darwin.md section 2; the receipt's
// seatbelt_sha256). Its rules are the ones M8's profile leg measured on
// macOS 27.2 (cilockd-node-everywhere.md section 8.1): no IP at all, one unix
// path allowed, which is the launch's sign.sock in the agent's box directory,
// and the verifier's denied set (RequiredDarwinDeniedPaths) denied. Seatbelt
// matches resolved paths, so every /var path is written /private/var. One
// fixed text for every agent, so one published digest: the per-agent part
// is a pattern, never a substitution.
var SeatbeltProfile = buildSeatbelt()

func buildSeatbelt() string {
	var b strings.Builder
	b.WriteString(`(version 1)
; cilock agent box: applied by "cilock node shim" before it execs the agent.
; Do not edit: a launch receipt names this profile's digest, and a verifier
; credits only published digests.
(allow default)
(deny network*)
(allow network-outbound (remote unix-socket (path-regex #"^` + seatbeltPath(DarwinBoxDir) + `/[a-z_][-a-z0-9_]*/sign\.sock$")))
`)
	for _, p := range nodeevidence.RequiredDarwinDeniedPaths {
		b.WriteString(`(deny file-read* file-write* (literal "` + seatbeltPath(p) + `"))` + "\n")
	}
	return b.String()
}

// seatbeltPath is p as Seatbelt matches it: /var is a symlink to /private/var.
func seatbeltPath(p string) string {
	if strings.HasPrefix(p, "/var/") {
		return "/private" + p
	}
	return p
}

// SeatbeltProfileSHA256 is the receipt's seatbelt_sha256.
func SeatbeltProfileSHA256() string { return sha256Hex([]byte(SeatbeltProfile)) }
