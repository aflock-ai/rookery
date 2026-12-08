// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package workspaceinit writes the first draft of a repository's
// .cilock/flake.nix from the toolchain versions the repository already pins
// (docs/design/planned/pushgate-compute.md 4.7). It only generates text: no
// network, no Nix, no toolchain realization. The same repository files always
// give the same bytes.
package workspaceinit

import (
	"fmt"
	"sort"
	"strings"
)

// NixpkgsRev is the one nixpkgs revision every generated flake pins. It is a
// constant, not a lookup, so `cilock workspace init` never reaches the network
// and the same repository gives the same flake on every machine and release.
//
// How it is chosen: the revision is the one Judge's own toolchain flake
// already locks (deploy/fleet/flake.lock, nodes.nixpkgs.locked.rev), so it is a
// revision that is known to evaluate and that the binary cache holds. Pins are
// positive: a repository pinning a version this revision does not carry is
// reported as "could not map", never moved to a neighbouring version.
//
// How it is updated: change NixpkgsRev and the tables below in one commit, and
// regenerate the goldens (CILOCK_WORKSPACE_INIT_REGEN=1). The tables must be
// re-read from the new revision, because nixpkgs deletes an end-of-life
// compiler by aliasing it to a throw (at the current revision go_1_25 and
// nodejs_20 evaluate to "removed", go_1_24 and nodejs_18 are gone). On any
// machine with Nix:
//
//	nix eval --impure --json --file probe.nix   # per attribute: p ? ${attr} and p.${attr}.version
//	  where p = (builtins.getFlake "github:NixOS/nixpkgs/<rev>").legacyPackages.x86_64-linux
//
// An attribute that evaluates and reports a version goes in; one that throws
// or is missing stays out. Probed 2026-12-07 for the revision below.
//
// The lock that fixes each output's SHA-256 NAR hash (docs 4.9) is written
// beside the flake by a later change; this constant is the input that lock
// will be computed from.
const NixpkgsRev = "2786a2a72088ecf32aea5b3ec52099e6a7cff78f"

// carried is one toolchain nixpkgs offers at NixpkgsRev: the attribute and the
// full version it builds. Only go.mod's go and toolchain lines are floors
// (go 1.26.4 is met by 1.26.11); every other exact pin must equal the carried
// version, and a ^ or ~ range must contain it.
type carried struct {
	attr    string
	version string
}

// The tables map a pin's key (go "1.26", node "22", python "3.12") to what
// nixpkgs carries at NixpkgsRev. Probed 2026-12-07.
var (
	goTable = map[string]carried{
		"1.26": {"go_1_26", "1.26.11"},
		"1.27": {"go_1_27", "1.27.3"},
	}
	nodeTable = map[string]carried{
		"22": {"nodejs_22", "22.23.5"},
		"24": {"nodejs_24", "24.22.2"},
		"26": {"nodejs_26", "26.13.1"},
	}
	pythonTable = map[string]carried{
		"3.11": {"python311", "3.11.18"},
		"3.12": {"python312", "3.12.16"},
		"3.13": {"python313", "3.13.18"},
		"3.14": {"python314", "3.14.10"},
		"3.15": {"python315", "3.15.2"},
	}
)

// rustVersion is what pkgs.rustc and pkgs.cargo build at NixpkgsRev. nixpkgs
// carries one Rust at a time, so only the channel "stable" and exactly this
// version map.
const rustVersion = "1.99.1"

// carriedList renders a table's keys for a "could not map" reason.
func carriedList(t map[string]carried) string {
	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ", ")
}

// match says how a pin relates to the version nixpkgs carries.
type match int

const (
	// exactPin: the pin names this version (every component it gives must
	// equal the carried one; "22" or "22.x" is any 22, "22.23.1" is only that).
	exactPin match = iota
	// atLeast: the pin is a floor within one key (go.mod's go line, a ^ range).
	atLeast
	// tildePin: a ~ range: same major.minor, and at least the pin.
	tildePin
)

// lookup finds the table row for the numeric version nums. keyLen is how many
// leading components form the key (go and python 2, node 1).
func lookup(t map[string]carried, nums []int, keyLen int, how match) (carried, string) {
	if len(nums) < keyLen {
		return carried{}, fmt.Sprintf("needs at least %d version components", keyLen)
	}
	parts := make([]string, keyLen)
	for i := range parts {
		parts[i] = fmt.Sprint(nums[i])
	}
	row, ok := t[strings.Join(parts, ".")]
	if !ok {
		return carried{}, fmt.Sprintf("not in the pinned nixpkgs table (it carries %s)", carriedList(t))
	}
	have, _ := splitVersion(row.version, false)
	if !satisfies(nums, have, how) {
		return carried{}, fmt.Sprintf("the pinned nixpkgs carries %s, which does not satisfy it", row.version)
	}
	return row, ""
}

// satisfies reports whether the carried version have meets the pin want.
func satisfies(want, have []int, how match) bool {
	if how == exactPin {
		return len(want) <= len(have) && equalPrefix(want, have)
	}
	if how == tildePin && len(want) > 0 && !equalPrefix(want[:min(len(want), 2)], have) {
		return false // ~22 stays in major 22, ~22.5 in minor 22.5
	}
	// Floor: have >= want, compared over want's components, padded with zero.
	for i, w := range want {
		h := 0
		if i < len(have) {
			h = have[i]
		}
		if h != w {
			return h > w
		}
	}
	return true
}

func equalPrefix(want, have []int) bool {
	for i, w := range want {
		if i >= len(have) || have[i] != w {
			return false
		}
	}
	return true
}
