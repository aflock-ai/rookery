// Copyright 2026 The Witness Contributors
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

package systempackages

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Mount is one line of /proc/self/mountinfo (proc(5)) as the attestor's process saw it. A consumer binding the
// package list to files a build read needs it: a mount over /usr/include serves other bytes under the same host path
// than the ones the package database governs (docs/design/planned/installed-version-binding.md, Decided).
type Mount struct {
	ID         int    `json:"id"`
	Parent     int    `json:"parent"`
	Device     string `json:"device"` // major:minor of the mounted filesystem
	Root       string `json:"root"`   // the directory of that filesystem mounted here ("/" unless a bind of a subtree)
	MountPoint string `json:"mountPoint"`
	FSType     string `json:"fsType"`
	Source     string `json:"source"`
}

// readMounts parses <procRoot>/self/mountinfo and reads the mount namespace link beside it. It returns no mounts
// when the file cannot be read or any line does not parse: a partial table would read as "nothing covers this path".
func readMounts(procRoot string) ([]Mount, string) {
	b, err := os.ReadFile(filepath.Join(procRoot, "self", "mountinfo")) //nolint:gosec // G304: a fixed proc path
	if err != nil {
		return nil, ""
	}
	mounts := parseMountinfo(string(b))
	if mounts == nil {
		return nil, ""
	}
	ns, err := os.Readlink(filepath.Join(procRoot, "self", "ns", "mnt"))
	if err != nil {
		ns = ""
	}
	return mounts, ns
}

// parseMountinfo returns nil unless every non-empty line is a well-formed mountinfo entry. A field that is not
// valid UTF-8 refuses the table too: JSON would sign U+FFFD in its place, naming another path than the kernel's.
func parseMountinfo(s string) []Mount {
	var out []Mount
	for _, line := range strings.Split(s, "\n") {
		if line == "" {
			continue
		}
		m, ok := parseMountinfoLine(line)
		if !ok || !allUTF8(m.Device, m.Root, m.MountPoint, m.FSType, m.Source) {
			return nil
		}
		out = append(out, m)
	}
	return out
}

func allUTF8(fields ...string) bool {
	for _, f := range fields {
		if !utf8.ValidString(f) {
			return false
		}
	}
	return true
}

// parseMountinfoLine reads "id parent major:minor root mountpoint options [optional...] - fstype source superopts".
func parseMountinfoLine(line string) (Mount, bool) {
	f := strings.Split(line, " ")
	sep := -1
	for i := 6; i < len(f); i++ {
		if f[i] == "-" {
			sep = i
			break
		}
	}
	if sep < 0 || len(f) != sep+4 {
		return Mount{}, false
	}
	id, err1 := strconv.Atoi(f[0])
	parent, err2 := strconv.Atoi(f[1])
	root, ok1 := unescapeMountField(f[3])
	point, ok2 := unescapeMountField(f[4])
	source, ok3 := unescapeMountField(f[sep+2])
	if err1 != nil || err2 != nil || !ok1 || !ok2 || !ok3 || !strings.Contains(f[2], ":") || f[sep+1] == "" {
		return Mount{}, false
	}
	return Mount{ID: id, Parent: parent, Device: f[2], Root: root, MountPoint: point, FSType: f[sep+1], Source: source}, true
}

// unescapeMountField undoes the kernel's octal escapes (\040 space, \011 tab, \012 newline, \134 backslash), so a
// recorded path compares with the path a trace recorded. A backslash not followed by three octal digits is refused.
func unescapeMountField(s string) (string, bool) {
	if !strings.Contains(s, `\`) {
		return s, true
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+4 > len(s) {
			return "", false
		}
		v, err := strconv.ParseUint(s[i+1:i+4], 8, 8)
		if err != nil {
			return "", false
		}
		b.WriteByte(byte(v))
		i += 3
	}
	return b.String(), true
}
