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

package filecap

import (
	"fmt"
	"strings"
)

// The setcap clauses a traced run accepts, which cilock's help text and the
// setup docs print. Permitted only: with the effective bit (=ep) detect
// refuses every command. CAP_SETPCAP is there because the drops before the
// build empty the bounding set (dropBoundingSet). TraceGrantFanotify adds
// what the fanotify gate and leaving its mount namespace need.
const (
	TraceGrant         = "cap_bpf,cap_perfmon,cap_setpcap=p"
	TraceGrantFanotify = "cap_bpf,cap_perfmon,cap_setpcap,cap_sys_admin,cap_sys_chroot=p"
)

// ParseSetcap reads one setcap(8) clause, "<cap>[,<cap>...]<op><flags>" with
// op one of = + -, into the file permitted set it installs and whether it sets
// the file effective bit. Only the forms that install capabilities (= and +
// with p) are accepted; anything else is an error, never an empty grant.
func ParseSetcap(clause string) (permitted uint64, effective bool, err error) {
	i := strings.IndexAny(clause, "=+-")
	if i <= 0 {
		return 0, false, fmt.Errorf("setcap clause %q: no capability list before =, + or -", clause)
	}
	names, op, flags := clause[:i], clause[i], clause[i+1:]
	if op == '-' || strings.Trim(flags, "eip") != "" || !strings.Contains(flags, "p") {
		return 0, false, fmt.Errorf("setcap clause %q: want <caps>=p or <caps>+p", clause)
	}
	for _, n := range strings.Split(names, ",") {
		found := false
		for bit, known := range capNames {
			if strings.EqualFold(n, known) {
				permitted |= Mask(bit)
				found = true
				break
			}
		}
		if !found {
			return 0, false, fmt.Errorf("setcap clause %q: unknown capability %q", clause, n)
		}
	}
	return permitted, strings.Contains(flags, "e"), nil
}
