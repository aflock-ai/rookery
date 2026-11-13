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

package policy

import (
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"

	"github.com/aflock-ai/rookery/attestation/log"
)

// #19084: Go does not read the container's memory limit. With GOMEMLIMIT unset
// the runtime limit is math.MaxInt64, so the Rego memory guard had no
// headroom check, and a verify that outgrew a 4 GiB container was OOM-killed
// (exit 137) before the guard could refuse it. These helpers read the cgroup
// limit so both the guard and the Go collector can see it.

const (
	// cgroupUnlimited is the floor above which a cgroup v1 limit is the
	// kernel's "no limit" sentinel (9223372036854771712 on 4 KiB pages).
	cgroupUnlimited = uint64(1) << 62
)

// containerMemoryLimit returns the tightest memory limit that applies to this
// process's cgroup, reading under root ("/" outside tests). ok is false when
// no finite limit is found, on a non-Linux host, or when a file is unreadable.
func containerMemoryLimit(root string) (limit uint64, ok bool) {
	data, err := os.ReadFile(filepath.Join(root, "proc/self/cgroup")) //nolint:gosec // fixed path under the caller's root
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(parts) != 3 {
			continue
		}
		var l uint64
		var found bool
		switch {
		case parts[0] == "0" && parts[1] == "": // cgroup v2
			l, found = tightestAcrossMounts(cgroupMountsFor(root, true), "memory.max", parts[2])
		case slicesContain(strings.Split(parts[1], ","), "memory"): // cgroup v1
			l, found = tightestAcrossMounts(cgroupMountsFor(root, false), v1LimitFile, parts[2])
		}
		if found && (!ok || l < limit) {
			limit, ok = l, true
		}
	}
	return limit, ok
}

// cgroupMount is where a cgroup hierarchy is mounted: point is the directory
// (under the test root), and treeRoot is the hierarchy path that directory
// shows as its top. In a container with its own cgroup namespace treeRoot is
// "/", but with a bind-mounted subtree (/proc/self/cgroup still names the full
// host path) it is the container's own cgroup, and the process's path is
// relative to it.
type cgroupMount struct {
	point    string
	treeRoot string
}

// cgroupMountsFor returns every v2 or v1 memory mount in /proc/self/mountinfo
// (a container can carry several, bind-mounting different subtrees), or the
// conventional /sys/fs/cgroup layout when it names none.
func cgroupMountsFor(root string, v2 bool) []cgroupMount {
	fallback := cgroupMount{point: filepath.Join(root, "sys/fs/cgroup"), treeRoot: "/"}
	if !v2 {
		fallback.point = filepath.Join(fallback.point, "memory")
	}
	data, err := os.ReadFile(filepath.Join(root, "proc/self/mountinfo")) //nolint:gosec // fixed path under the caller's root
	if err != nil {
		return []cgroupMount{fallback}
	}
	var mounts []cgroupMount
	for _, line := range strings.Split(string(data), "\n") {
		pre, post, found := strings.Cut(line, " - ")
		fields := strings.Fields(pre)
		rest := strings.Fields(post)
		if !found || len(fields) < 5 || len(rest) < 3 {
			continue
		}
		want := rest[0] == "cgroup2"
		if !v2 {
			want = rest[0] == "cgroup" && slicesContain(strings.Split(rest[2], ","), "memory")
		}
		if want {
			mounts = append(mounts, cgroupMount{point: filepath.Join(root, fields[4]), treeRoot: path.Clean("/" + fields[3])})
		}
	}
	if len(mounts) == 0 {
		return []cgroupMount{fallback}
	}
	return mounts
}

// covers reports whether cgPath is the mount's tree root or beneath it, that
// is, whether the mount shows the process's cgroup or one of its ancestors.
func (m cgroupMount) covers(cgPath string) bool {
	cg := path.Clean("/" + cgPath)
	return m.treeRoot == "/" || cg == m.treeRoot || strings.HasPrefix(cg, m.treeRoot+"/")
}

// tightestAcrossMounts takes the tightest limit over every mount that covers
// the process's cgroup. A mount that does not cover it shows some other
// cgroup, whose limit does not govern this process, so with no covering mount
// there is no detected limit.
func tightestAcrossMounts(mounts []cgroupMount, file, cgPath string) (limit uint64, ok bool) {
	for _, m := range mounts {
		if !m.covers(cgPath) {
			continue
		}
		if l, found := tightestLimit(m, file, cgPath); found && (!ok || l < limit) {
			limit, ok = l, true
		}
	}
	return limit, ok
}

// tightestLimit reads file in the process's cgroup directory and in every
// ancestor up to the mount point, all of which enforce a limit. "max" and the
// v1 no-limit sentinel mean unlimited. A process whose path is outside the
// mounted subtree sees only the mount point itself.
func tightestLimit(m cgroupMount, file, cgPath string) (limit uint64, ok bool) {
	rel := "/"
	cg := path.Clean("/" + cgPath)
	switch {
	case m.treeRoot == "/":
		rel = cg
	case cg == m.treeRoot:
	case strings.HasPrefix(cg, m.treeRoot+"/"):
		rel = cg[len(m.treeRoot):]
	}
	dirs := []string{m.point}
	for p := rel; p != "/"; p = path.Dir(p) {
		dirs = append(dirs, filepath.Join(m.point, filepath.FromSlash(p)))
	}
	// dirs[0] is the mount point; the loop above appended the process's own
	// directory next (when it is not the mount point itself), then its
	// ancestors, nearest first.
	own := 0
	if len(dirs) > 1 {
		own = 1
	}
	for i, d := range dirs {
		// On cgroup v1 an ancestor's limit constrains its descendants only
		// when that ancestor accounts hierarchically (memory.use_hierarchy=1).
		// The process's own cgroup always applies.
		if file == v1LimitFile && i != own && !v1Hierarchical(d) {
			continue
		}
		v, found := readCgroupLimit(filepath.Join(d, file))
		if found && (!ok || v < limit) {
			limit, ok = v, true
		}
	}
	return limit, ok
}

const v1LimitFile = "memory.limit_in_bytes"

// v1Hierarchical reports whether the v1 memory cgroup at dir accounts its
// descendants' memory (memory.use_hierarchy reads 1). An unreadable or other
// value means its limit does not constrain them.
func v1Hierarchical(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "memory.use_hierarchy")) //nolint:gosec // fixed cgroup file name under the caller's root
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

func readCgroupLimit(name string) (uint64, bool) {
	b, err := os.ReadFile(name) //nolint:gosec // fixed cgroup file names under the caller's root
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64) // "max" fails to parse: unlimited
	if err != nil || v == 0 || v >= cgroupUnlimited {
		return 0, false
	}
	return v, true
}

func slicesContain(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

var (
	containerLimitOnce sync.Once
	containerLimit     uint64
)

// cachedContainerMemoryLimit reads the cgroup once per process; 0 means none.
func cachedContainerMemoryLimit() uint64 {
	containerLimitOnce.Do(func() {
		if l, ok := containerMemoryLimit("/"); ok {
			containerLimit = l
		}
	})
	return containerLimit
}

// applyContainerMemoryLimit sets the Go soft memory limit to a fraction of the
// container limit, unless GOMEMLIMIT is set or something already set a limit.
// The limit is 90% of the container's: the rest covers stacks, runtime
// metadata, and memory the heap statistics do not count. It returns the limit
// it set, or 0 when it changed nothing.
func applyContainerMemoryLimit(root string) int64 {
	if os.Getenv("GOMEMLIMIT") != "" || debug.SetMemoryLimit(-1) != math.MaxInt64 {
		return 0
	}
	l, ok := containerMemoryLimit(root)
	if !ok || l > math.MaxInt64 {
		return 0
	}
	soft := int64(l / 10 * 9) // 90%, in integers so the value is exact
	debug.SetMemoryLimit(soft)
	return soft
}

// ApplyContainerMemoryLimit makes a memory-limited container visible to the
// Go collector and to the Rego memory guard. Call it once at the start of a
// command that verifies evidence. GOMEMLIMIT, when set, always wins. The limit
// is soft: it makes the collector work harder near the ceiling, and the guard
// refuses an evaluation before the container is killed.
func ApplyContainerMemoryLimit() {
	if soft := applyContainerMemoryLimit("/"); soft > 0 {
		log.Debugf("memory: no GOMEMLIMIT; set the soft limit to %d bytes (90%% of the container limit)", soft)
	}
}
