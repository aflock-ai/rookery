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

// Package nodereadback reads the kernel's view of a launched agent from /proc
// (plan docs/design/planned/alps2-linux-v5.md, B5 and C5). Every parser is
// strict: a missing, repeated or malformed field is an error, never a default.
package nodereadback

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// ProcStatus is the subset of /proc/<pid>/status the receipt credits.
type ProcStatus struct {
	UID        [4]uint64 // real, effective, saved, filesystem
	NoNewPrivs uint64
	Seccomp    uint64
	Caps       map[string]uint64 // CapInh, CapPrm, CapEff, CapBnd, CapAmb
}

var capFields = []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"}

// ParseStatus requires Uid, NoNewPrivs, Seccomp and the five capability sets,
// each exactly once.
func ParseStatus(b []byte) (ProcStatus, error) {
	want := map[string]bool{"Uid": true, "NoNewPrivs": true, "Seccomp": true}
	for _, c := range capFields {
		want[c] = true
	}
	st := ProcStatus{Caps: map[string]uint64{}}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok || !want[key] {
			continue
		}
		if seen[key] {
			return ProcStatus{}, fmt.Errorf("status: %s appears twice", key)
		}
		seen[key] = true
		if err := st.set(key, strings.TrimSpace(val)); err != nil {
			return ProcStatus{}, fmt.Errorf("status: %s: %w", key, err)
		}
	}
	for k := range want {
		if !seen[k] {
			return ProcStatus{}, fmt.Errorf("status: no %s line", k)
		}
	}
	return st, nil
}

func (st *ProcStatus) set(key, val string) error {
	var err error
	switch key {
	case "Uid":
		f := strings.Fields(val)
		if len(f) != 4 {
			return errors.New("want four ids")
		}
		for i := range f {
			if st.UID[i], err = strconv.ParseUint(f[i], 10, 32); err != nil {
				return err
			}
		}
	case "NoNewPrivs":
		st.NoNewPrivs, err = strconv.ParseUint(val, 10, 8)
	case "Seccomp":
		st.Seccomp, err = strconv.ParseUint(val, 10, 8)
	default:
		if len(val) != 16 {
			return errors.New("want 16 hex digits")
		}
		st.Caps[key], err = strconv.ParseUint(val, 16, 64)
	}
	return err
}

// ParseCgroup accepts only the cgroup v2 form: exactly one line, "0::<path>".
func ParseCgroup(b []byte) (string, error) {
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "0::/") {
		return "", errors.New("cgroup: want exactly one cgroup v2 line")
	}
	return strings.TrimPrefix(lines[0], "0::"), nil
}

// Mount is one /proc/<pid>/mountinfo entry, with Root and Point unescaped.
type Mount struct {
	ID, Parent  int
	Dev         string
	Root, Point string
	FSType      string
	Source      string
}

// ParseMountinfo parses every line; one malformed line fails the whole read.
func ParseMountinfo(b []byte) ([]Mount, error) {
	var out []Mount
	for n, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		m, err := parseMountLine(line)
		if err != nil {
			return nil, fmt.Errorf("mountinfo line %d: %w", n+1, err)
		}
		out = append(out, m)
	}
	return out, nil
}

var devNumber = regexp.MustCompile(`^[0-9]+:[0-9]+$`)

// parseMountLine requires the six fixed fields, the "-" separator, and exactly
// the three fields after it (fstype, source, super options), none empty.
func parseMountLine(line string) (Mount, error) {
	f := strings.Split(line, " ")
	sep := -1
	for i := 6; i < len(f); i++ {
		if f[i] == "-" {
			sep = i
			break
		}
	}
	if sep < 0 || len(f) != sep+4 || slices.Contains(f, "") || !devNumber.MatchString(f[2]) {
		return Mount{}, errors.New("malformed")
	}
	id, err1 := strconv.Atoi(f[0])
	parent, err2 := strconv.Atoi(f[1])
	root, err3 := unescape(f[3])
	point, err4 := unescape(f[4])
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return Mount{}, err
	}
	if !strings.HasPrefix(root, "/") || !strings.HasPrefix(point, "/") {
		return Mount{}, errors.New("root and mount point must be absolute")
	}
	return Mount{ID: id, Parent: parent, Dev: f[2], Root: root, Point: point, FSType: f[sep+1], Source: f[sep+2]}, nil
}

// unescape reverses the kernel's \ooo octal escaping of space, tab, newline
// and backslash in mountinfo paths.
func unescape(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+4 > len(s) {
			return "", fmt.Errorf("bad escape in %q", s)
		}
		v, err := strconv.ParseUint(s[i+1:i+4], 8, 8)
		if err != nil {
			return "", fmt.Errorf("bad escape in %q", s)
		}
		b.WriteByte(byte(v))
		i += 3
	}
	return b.String(), nil
}

// ParseNetDev returns the sorted interface names in /proc/<pid>/net/dev.
func ParseNetDev(b []byte) ([]string, error) {
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) < 2 || !strings.HasPrefix(lines[0], "Inter-|") || !strings.HasPrefix(lines[1], " face |") {
		return nil, errors.New("net/dev: want both header lines")
	}
	var names []string
	for _, l := range lines[2:] {
		name, rest, ok := strings.Cut(l, ":")
		counters := strings.Fields(rest)
		if !ok || strings.TrimSpace(name) == "" || len(counters) != 16 {
			return nil, fmt.Errorf("net/dev: malformed line %q", l)
		}
		for _, c := range counters {
			if _, err := strconv.ParseUint(c, 10, 64); err != nil {
				return nil, fmt.Errorf("net/dev: malformed line %q", l)
			}
		}
		names = append(names, strings.TrimSpace(name))
	}
	sort.Strings(names)
	return names, nil
}
