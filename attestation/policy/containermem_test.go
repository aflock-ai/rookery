// jade:ring local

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

// #19084: the container's cgroup memory limit feeds the Rego guard and the Go
// soft limit when GOMEMLIMIT is unset. These tests build a fake root with the
// cgroup files and mutate the process-wide runtime limit: no t.Parallel().

import (
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/require"
)

func fakeCgroupRoot(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	}
	return root
}

func TestContainerMemoryLimit(t *testing.T) {
	const gib = 1 << 30
	cases := []struct {
		name   string
		files  map[string]string
		want   uint64
		wantOK bool
	}{
		{"v2 private namespace", map[string]string{
			"proc/self/cgroup":         "0::/\n",
			"sys/fs/cgroup/memory.max": "4294967296\n",
		}, 4 * gib, true},
		{"v2 max is no limit", map[string]string{
			"proc/self/cgroup":         "0::/\n",
			"sys/fs/cgroup/memory.max": "max\n",
		}, 0, false},
		{"v2 host namespace takes the tightest ancestor", map[string]string{
			"proc/self/cgroup": "0::/system.slice/docker-abc.scope\n",
			"sys/fs/cgroup/system.slice/docker-abc.scope/memory.max": "max\n",
			"sys/fs/cgroup/system.slice/memory.max":                  "2147483648\n",
		}, 2 * gib, true},
		{"v1 limit", map[string]string{
			"proc/self/cgroup":                           "11:memory:/\n3:cpu,cpuacct:/\n",
			"sys/fs/cgroup/memory/memory.limit_in_bytes": "4294967296\n",
		}, 4 * gib, true},
		{"v1 unlimited sentinel", map[string]string{
			"proc/self/cgroup":                           "11:memory:/\n",
			"sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712\n",
		}, 0, false},
		{"v1 nested path", map[string]string{
			"proc/self/cgroup": "4:cpu:/\n9:memory:/docker/abc\n",
			"sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes": "9223372036854771712\n",
			"sys/fs/cgroup/memory/docker/memory.limit_in_bytes":     "1073741824\n",
			"sys/fs/cgroup/memory/docker/memory.use_hierarchy":      "1\n",
			"sys/fs/cgroup/memory/memory.use_hierarchy":             "1\n",
		}, gib, true},
		{"v1 subtree mount: child limit lives under the mount, not the host path", map[string]string{
			"proc/self/cgroup":                               "9:memory:/docker/abc/job\n",
			"proc/self/mountinfo":                            "30 25 0:26 /docker/abc /sys/fs/cgroup/memory ro,nosuid - cgroup cgroup rw,memory\n",
			"sys/fs/cgroup/memory/memory.limit_in_bytes":     "4294967296\n",
			"sys/fs/cgroup/memory/memory.use_hierarchy":      "1\n",
			"sys/fs/cgroup/memory/job/memory.limit_in_bytes": "1073741824\n",
		}, gib, true},
		{"v2 subtree mount: child limit lives under the mount", map[string]string{
			"proc/self/cgroup":             "0::/kubepods/pod1/ctr\n",
			"proc/self/mountinfo":          "31 25 0:27 /kubepods/pod1 /sys/fs/cgroup rw - cgroup2 cgroup rw\n",
			"sys/fs/cgroup/memory.max":     "4294967296\n",
			"sys/fs/cgroup/ctr/memory.max": "2147483648\n",
		}, 2 * gib, true},
		{"process outside every mounted subtree has no detected limit", map[string]string{
			"proc/self/cgroup":                     "0::/elsewhere/x\n",
			"proc/self/mountinfo":                  "31 25 0:27 /kubepods/pod1 /sys/fs/cgroup rw - cgroup2 cgroup rw\n",
			"sys/fs/cgroup/memory.max":             "1\n",
			"sys/fs/cgroup/elsewhere/x/memory.max": "1\n",
		}, 0, false},
		{"an unrelated subtree mount listed first does not hide the covering mount", map[string]string{
			"proc/self/cgroup": "0::/jobs/a\n",
			"proc/self/mountinfo": "31 25 0:27 /other /mnt/other rw - cgroup2 cgroup rw\n" +
				"32 25 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n",
			"mnt/other/memory.max":            "max\n",
			"sys/fs/cgroup/jobs/a/memory.max": "1073741824\n",
		}, gib, true},
		{"v1 parent without use_hierarchy does not constrain its child", map[string]string{
			"proc/self/cgroup": "9:memory:/docker/abc\n",
			"sys/fs/cgroup/memory/docker/memory.limit_in_bytes":     "1073741824\n",
			"sys/fs/cgroup/memory/docker/memory.use_hierarchy":      "0\n",
			"sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes": "4294967296\n",
		}, 4 * gib, true},
		{"v1 hierarchical parent constrains its child", map[string]string{
			"proc/self/cgroup": "9:memory:/docker/abc\n",
			"sys/fs/cgroup/memory/docker/memory.limit_in_bytes":     "1073741824\n",
			"sys/fs/cgroup/memory/docker/memory.use_hierarchy":      "1\n",
			"sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes": "4294967296\n",
		}, gib, true},
		{"v1 ancestor with no use_hierarchy file is not trusted", map[string]string{
			"proc/self/cgroup": "9:memory:/docker/abc\n",
			"sys/fs/cgroup/memory/docker/memory.limit_in_bytes":     "1073741824\n",
			"sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes": "4294967296\n",
		}, 4 * gib, true},
		{"garbage is ignored", map[string]string{
			"proc/self/cgroup":         "0::/\n",
			"sys/fs/cgroup/memory.max": "lots\n",
		}, 0, false},
		{"no cgroup file, not Linux", map[string]string{}, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := containerMemoryLimit(fakeCgroupRoot(t, tc.files))
			require.Equal(t, tc.wantOK, ok)
			require.Equal(t, tc.want, got)
		})
	}
}

func restoreMemoryLimit(t *testing.T) {
	t.Helper()
	prev := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(prev) })
}

func TestApplyContainerMemoryLimit(t *testing.T) {
	root := fakeCgroupRoot(t, map[string]string{
		"proc/self/cgroup":         "0::/\n",
		"sys/fs/cgroup/memory.max": "4294967296\n",
	})

	t.Run("unset GOMEMLIMIT takes 90 percent of the container limit", func(t *testing.T) {
		restoreMemoryLimit(t)
		debug.SetMemoryLimit(math.MaxInt64)
		t.Setenv("GOMEMLIMIT", "")
		want := int64(4<<30) / 10 * 9
		require.Equal(t, want, applyContainerMemoryLimit(root))
		require.Equal(t, want, debug.SetMemoryLimit(-1))
	})
	t.Run("explicit GOMEMLIMIT wins", func(t *testing.T) {
		restoreMemoryLimit(t)
		debug.SetMemoryLimit(math.MaxInt64)
		t.Setenv("GOMEMLIMIT", "2GiB")
		require.Zero(t, applyContainerMemoryLimit(root))
		require.Equal(t, int64(math.MaxInt64), debug.SetMemoryLimit(-1))
	})
	t.Run("a limit already set is left alone", func(t *testing.T) {
		restoreMemoryLimit(t)
		debug.SetMemoryLimit(1 << 30)
		t.Setenv("GOMEMLIMIT", "")
		require.Zero(t, applyContainerMemoryLimit(root))
		require.Equal(t, int64(1<<30), debug.SetMemoryLimit(-1))
	})
	t.Run("no container limit changes nothing", func(t *testing.T) {
		restoreMemoryLimit(t)
		debug.SetMemoryLimit(math.MaxInt64)
		t.Setenv("GOMEMLIMIT", "")
		none := fakeCgroupRoot(t, map[string]string{
			"proc/self/cgroup":         "0::/\n",
			"sys/fs/cgroup/memory.max": "max\n",
		})
		require.Zero(t, applyContainerMemoryLimit(none))
		require.Equal(t, int64(math.MaxInt64), debug.SetMemoryLimit(-1))
	})
}

// With no GOMEMLIMIT the guard's headroom ceiling comes from the cgroup.
func TestHeapCeilingFallsBackToTheContainerLimit(t *testing.T) {
	restoreMemoryLimit(t)
	debug.SetMemoryLimit(math.MaxInt64)
	containerLimitOnce.Do(func() {}) // consume the real read, then inject
	prev := containerLimit
	t.Cleanup(func() { containerLimit = prev })

	containerLimit = 0
	require.Zero(t, heapCeiling(), "no limit anywhere: no headroom check")

	containerLimit = 4 << 30
	require.Equal(t, uint64(float64(4<<30)*regoHeadroomFraction), heapCeiling())

	debug.SetMemoryLimit(1 << 30)
	require.Equal(t, uint64(float64(1<<30)*regoHeadroomFraction), heapCeiling(), "GOMEMLIMIT still wins")
}
