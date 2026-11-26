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

// Package nix is the nix attestor. It records, for the Nix profile a step ran
// with, the profile's resolved store path, the closure behind it, and for every
// path in that closure the narHash RECOMPUTED from the bytes in the store next
// to the narHash Nix's database claims. It also records the sha256 of the
// commit's flake.lock and the trust settings of nix.conf.
//
// A store path name is a hash of how a path was built, not of what is in it
// (input-addressed paths), and the database that holds the narHashes is
// root-writable. Neither is evidence about content. The recomputed narHash is:
// it is the sha256 of the NAR serialization of the path as it is on disk now.
// Both values are recorded and a difference is a recorded fact, never an error.
//
// The attestor records facts and never a verdict: whether the closure is the
// approved one is for policy.
package nix

import (
	"strings"
)

// storeTied is true for the selectors that name this host's own store: nothing, local, daemon or auto, with no
// parameters. Anything else, a query such as local?root=/alt included, makes nix-store answer about a tree
// other than the one hashed.
func storeTied(sel string) bool {
	switch strings.TrimSpace(sel) {
	case "", "local", "auto", "daemon":
		return true
	}
	return false
}

// storeUntied says, when the Nix store in use is not this host's local one, why the closure is not claimed.
// nix-store would answer about that store while the paths are hashed from this host's disk, and the two
// need not be the same bytes. The selectors are judged as written: the recorded store setting has had its
// query removed, which would turn local?root=/alt into local.
func (a *Attestor) storeUntied() string {
	for _, v := range storeSelectors {
		if _, set := a.lookup(v); set {
			return v + " is set, which selects a daemon or store directory that is not tied to this host's filesystem, so no closure is claimed"
		}
	}
	// NIX_REMOTE is the default of the store setting; an assignment in the configuration replaces it.
	if a.Conf.storeSet {
		if !storeTied(a.Conf.storeSel) {
			return untiedMessage("the store setting", a.Conf.storeSel)
		}
		return ""
	}
	if sel := a.env("NIX_REMOTE"); !storeTied(sel) {
		return untiedMessage("NIX_REMOTE", sel)
	}
	return ""
}

func untiedMessage(from, sel string) string {
	sc := schemeOf(sel)
	return from + " selects a store (" + sc[:min(len(sc), 16)] + ") that is not tied to this host's filesystem, so no closure is claimed"
}
