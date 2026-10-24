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

package runnersock

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	ne "github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// The node and job rules of cilockd-slsa-build-l3.md §6.3, as reasons. Each
// failed rule is named, in the order the section lists them, so a runner
// and an operator see every rule a configuration breaks, not the first one.
// A rule that passes says nothing. The names are the ones the GitLab fork's
// mock answers with (cilocktest/schema.go), so the e2e rows read the same
// text from the real daemon (cilockd-builder-grant-p2.md G6).

// minShutdownTimeoutS is Docker's stop grace (10 s) plus job_end's budget
// (120 s, §5.4): a forced runner shutdown must not drop job_end (§6.3).
const minShutdownTimeoutS = 130

// executorDocker is the one executor with a hardened class (§3.2).
const executorDocker = "docker"

// pinnedTrue and pinnedFalse are the feature flags a hardened runner pins in
// [runners.feature_flags] (§6.3); an absent one is unpinned, which any job
// variable can set.
var (
	pinnedTrue  = []string{"FF_NETWORK_PER_BUILD", "FF_USE_NATIVE_CONTAINER_STOP"}
	pinnedFalse = []string{"FF_CONCRETE", "FF_SCRIPT_TO_STEP_MIGRATION", "FF_SUSPENDABLE_ENVIRONMENTS"}
)

// helloRules is every node rule the configuration breaks.
func helloRules(m *ne.RunnerHello) []string {
	var out []string
	if m.Config.ShutdownTimeoutS <= minShutdownTimeoutS {
		out = append(out, fmt.Sprintf("runner-config: shutdown_timeout %d s does not exceed Docker's stop grace (10 s) plus job_end (120 s)", m.Config.ShutdownTimeoutS))
	}
	if m.Config.SessionServer {
		out = append(out, "runner-config: session_server is configured")
	}
	if !helperPinned.MatchString(m.Runner.HelperImage) {
		out = append(out, "runner-config: the helper image is not pinned by digest")
	}
	for _, r := range m.Config.Runners {
		out = append(out, runnerRules(r)...)
	}
	return out
}

// rule is one check: the reason it gives when broken.
type rule struct {
	broken bool
	why    string
}

// failed is the reasons of the broken rules, in order.
func failed(rules []rule) []string {
	var out []string
	for _, r := range rules {
		if r.broken {
			out = append(out, r.why)
		}
	}
	return out
}

// runnerRules is every node rule one [[runners]] entry breaks.
func runnerRules(r ne.RunnerEntry) []string {
	var broken []string
	if r.Executor != executorDocker {
		broken = append(broken, "executor "+r.Executor)
	}
	broken = append(broken, flagRules(r.FeatureFlags)...)
	switch {
	case r.Docker != nil:
		broken = append(broken, dockerRules(r.Docker)...)
	case r.Executor == executorDocker:
		broken = append(broken, "no docker section")
	}
	out := make([]string, len(broken))
	for i, b := range broken {
		out[i] = "runner-config: runner " + r.ID + ": " + b
	}
	return out
}

// flagRules is every pinned feature flag (§6.3) the flags do not pin. An
// absent flag is unpinned: a job variable can set it.
func flagRules(flags map[string]bool) []string {
	var out []string
	for _, f := range pinnedTrue {
		if v, pinned := flags[f]; !pinned || !v {
			out = append(out, f+" is not pinned true")
		}
	}
	for _, f := range pinnedFalse {
		if v, pinned := flags[f]; !pinned || v {
			out = append(out, f+" is not pinned false")
		}
	}
	return out
}

// dockerRules is every [runners.docker] rule of §6.3 the section breaks.
func dockerRules(d *ne.DockerConfig) []string {
	out := failed([]rule{
		{d.Privileged || d.ServicesPrivileged || len(d.AllowedPrivilegedImages) > 0 || len(d.AllowedPrivilegedServices) > 0,
			"privileged containers are allowed"},
		{len(d.CapAdd) > 0, "cap_add is not empty"},
		{len(d.Devices) > 0, "devices is not empty"},
		{len(d.DeviceCgroupRules) > 0, "device_cgroup_rules is not empty"},
		{len(d.VolumesFrom) > 0, "volumes_from is not empty"},
		{!slices.Contains(d.CapDrop, "NET_RAW"), "cap_drop lacks NET_RAW"},
		{d.NetworkMode != "", "network_mode is set (the job needs its per-build network)"},
		{!slices.Contains([]string{"", "unix:///var/run/docker.sock", "unix:///run/docker.sock"}, d.Host),
			"docker host is not the local daemon"},
		{slices.ContainsFunc(d.Volumes, func(v string) bool { return !readOnlyBind(v) }),
			"a volume is not a read-only host bind"},
		{!d.DisableCache || d.CacheDir != "", "the runner cache is enabled"},
		{!slices.Contains([]string{"", "runc", "sysbox-runc"}, d.Runtime), "runtime " + d.Runtime},
		{d.UsernsMode == "host", "userns_mode host"},
	})
	for _, o := range d.SecurityOpt {
		if strings.Contains(o, "unconfined") {
			out = append(out, "security_opt "+o)
		}
	}
	return out
}

// forbiddenHostPaths are §6.3's host paths a job must not see, spelled in
// the canonical form hostPath gives (/var/run is /run).
var forbiddenHostPaths = []string{"/dev", "/run/cilockd", "/var/lib/cilockd", "/etc/cilockd", "/run/docker.sock", "/run/containerd"}

// readOnlyBind is "<host>:<target>:ro" (with only ro among the options) whose
// host path neither is, lies under, nor contains one of §6.3's forbidden
// paths: a bind of a parent exposes the child, and read-only does not stop
// a connect on a Unix socket. The grant's bind allowlist narrows it further
// once it exists (P2).
func readOnlyBind(v string) bool {
	parts := strings.Split(v, ":")
	if len(parts) != 3 || !strings.HasPrefix(parts[0], "/") || parts[2] != "ro" {
		return false
	}
	host := hostPath(parts[0])
	if exposesForbidden(host) {
		return false
	}
	// Docker follows the source's symlinks, so a path that only names a
	// forbidden directory through a link exposes it all the same (#15338).
	resolved, ok := resolvedHostPath(host)
	return ok && !exposesForbidden(hostPath(resolved))
}

func exposesForbidden(host string) bool {
	for _, f := range forbiddenHostPaths {
		if within(host, f) || within(f, host) {
			return true
		}
	}
	return strings.HasSuffix(host, ".sock")
}

// resolvedHostPath is p with the symlinks of its longest existing prefix
// resolved on this host; the rest is a directory Docker would create. A
// prefix that cannot be read or resolved (a dangling link) is not ok.
func resolvedHostPath(p string) (string, bool) {
	rest := ""
	for cur := p; ; cur = path.Dir(cur) {
		_, err := os.Lstat(cur)
		if err == nil {
			r, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", false
			}
			return path.Join(r, rest), true
		}
		if !errors.Is(err, fs.ErrNotExist) || cur == "/" {
			return "", false
		}
		rest = path.Join(path.Base(cur), rest)
	}
}

// hostPath is the absolute path p names, lexically: ".", ".." and repeated
// or trailing slashes resolved the way Docker resolves a bind source, and
// /var/run, a symlink to /run on every systemd host, folded onto /run.
func hostPath(p string) string {
	c := path.Clean(p)
	if within(c, "/var/run") {
		c = "/run" + strings.TrimPrefix(c, "/var/run")
	}
	return c
}

// within reports whether p is dir or lies under it; both are clean and
// absolute, and every path is within "/".
func within(p, dir string) bool {
	return p == dir || dir == "/" || strings.HasPrefix(p, dir+"/")
}

// jobRules is every job rule a job_begin breaks (§5.5, §6.3), in the order
// the GitLab fork's mock checks them.
func jobRules(m *ne.JobBegin) []string {
	u, e := m.UseCase, m.Execution
	out := failed([]rule{
		{u.Privileged, "runner-use-case: privileged"},
		{u.DinD, "runner-use-case: dind"},
		{u.DockerSocket, "runner-use-case: docker_socket"},
		{strings.TrimSpace(u.DockerHost) != "", "runner-use-case: docker_host"},
		{m.Job.Fork, "runner-fork"},
		// The ref GitLab verifies is the authority (§5.5); a merge
		// request's is never hardened, whatever the fork flag says.
		{strings.HasPrefix(m.Job.Ref, "refs/merge-requests/") || m.Job.PipelineSource == "merge_request_event",
			"runner-ref: merge request"},
		{m.Executor != executorDocker, "runner-executor: " + m.Executor},
		{e.Path != "script", "runner-execution: path " + e.Path},
		{e.GitStrategy != "clone", "runner-execution: git_strategy " + e.GitStrategy},
	})
	// "Flags as pinned" (§6.3): the job's effective flags, which a job
	// variable can set, must agree with the node's pins.
	for _, f := range flagRules(e.FeatureFlags) {
		out = append(out, "runner-execution: "+f)
	}
	if e.CacheRestore {
		out = append(out, "runner-execution: cache_restore")
	}
	return out
}
