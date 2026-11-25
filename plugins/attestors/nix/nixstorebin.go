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

package nix

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// defaultNixStoreCandidates are where a runner's own nix-store is. They are
// fixed, never PATH: a project's dev shell controls PATH and can put a wrapper
// first that leaves dependencies out of its answer. These are the links Nix's
// installers and NixOS make for the system profile.
var defaultNixStoreCandidates = []string{
	"/nix/var/nix/profiles/default/bin/nix-store",
	"/run/current-system/sw/bin/nix-store",
}

// verifyNixStore says whether the binary at path may be asked for a closure.
// It must resolve, through every link, to a regular file under storeDir, owned
// by root and not writable by group or other, so that neither the project being
// built nor the user running it can have replaced it. A single-user install
// (a store owned by the user) does not qualify, and records no closure. It returns the resolved path it
// checked: that, and no second resolution of the name, is what is run.
func verifyNixStore(path, storeDir string) (string, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	if sd, err := filepath.EvalSymlinks(storeDir); err == nil {
		storeDir = sd
	}
	if rest, ok := strings.CutPrefix(real, storeDir+"/"); !ok || rest == "" {
		return "", fmt.Errorf("%s resolves to %s, which is not under %s", path, real, storeDir)
	}
	fi, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", real)
	}
	uid, ok := ownerUID(fi)
	if !ok {
		return "", fmt.Errorf("the owner of %s cannot be read on this platform", real)
	}
	if uid != 0 {
		return "", fmt.Errorf("%s is owned by uid %d, not root", real, uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("%s is writable by group or other", real)
	}
	return real, nil
}

// trustedNixStore returns the resolved path of the first candidate that verifies.
func trustedNixStore(candidates []string, storeDir string, verify func(path, storeDir string) (string, error)) (string, error) {
	var why []string
	for _, c := range candidates {
		resolved, err := verify(c, storeDir)
		if err != nil {
			why = append(why, err.Error())
			continue
		}
		return resolved, nil
	}
	if len(why) == 0 {
		return "", fmt.Errorf("no candidate location")
	}
	return "", fmt.Errorf("none of the fixed locations qualifies (%s)", strings.Join(why, "; "))
}
