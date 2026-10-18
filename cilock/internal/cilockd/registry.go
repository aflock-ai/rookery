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

package cilockd

import (
	"os"
	"path/filepath"
	"strconv"
)

// EntriesDir holds the registration entries (cilockd.md §3.4), one file per
// principal: uid-<n>.json or sid-<S-1-...>.json. Until enrollment writes them
// (phase1-pr-plan.md P27) only fixtures do. It sits in the state directory,
// which the unit creates cilockd-owned and 0711.
const EntriesDir = "/var/lib/cilockd/entries"

// Registry answers whether a caller has a registration entry. Any doubt is
// "no": an unreadable store refuses exactly what an absent entry refuses
// (cilockd.md §7.1 row 5).
type Registry interface {
	Registered(Caller) bool
}

// DirRegistry reads entries from dir.
type DirRegistry string

// Registered reports whether dir holds a regular file named for c. The name is
// built only from a uid that parses as a 32-bit number or a SID of the form
// S-1-..., so no caller-chosen text reaches the path. The entry's content is
// P27's; its presence is the whole answer here.
func (d DirRegistry) Registered(c Caller) bool {
	var name string
	switch {
	case c.UID != "" && c.SID == "":
		if _, err := strconv.ParseUint(c.UID, 10, 32); err != nil {
			return false
		}
		name = "uid-" + c.UID
	case c.SID != "" && c.UID == "" && validSID(c.SID):
		name = "sid-" + c.SID
	default:
		return false
	}
	fi, err := os.Lstat(filepath.Join(string(d), name+".json"))
	return err == nil && fi.Mode().IsRegular()
}
