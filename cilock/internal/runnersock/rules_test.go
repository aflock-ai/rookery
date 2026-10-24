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

package runnersock

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	ne "github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

// One fixture per node rule (L3 doc §6.3, phasing row P5a), each a single
// mutation of the shared vector that passes every rule. The reason names
// the rule, ahead of the missing grant.
func TestHelloNamesEveryBrokenNodeRule(t *testing.T) {
	cases := []struct{ name, from, to, want string }{
		{"shutdown_timeout at the bound", `"shutdown_timeout_s":300`, `"shutdown_timeout_s":130`,
			"runner-config: shutdown_timeout 130 s does not exceed Docker's stop grace (10 s) plus job_end (120 s)"},
		{"session_server", `"session_server":false`, `"session_server":true`, "runner-config: session_server is configured"},
		{"privileged", `"docker":{"privileged":false`, `"docker":{"privileged":true`, "runner 12: privileged containers are allowed"},
		{"services_privileged", `"services_privileged":false`, `"services_privileged":true`, "runner 12: privileged containers are allowed"},
		{"allowed_privileged_images", `"allowed_privileged_images":[]`, `"allowed_privileged_images":["dind"]`, "runner 12: privileged containers are allowed"},
		{"allowed_privileged_services", `"allowed_privileged_services":[]`, `"allowed_privileged_services":["dind"]`, "runner 12: privileged containers are allowed"},
		{"cap_add", `"cap_add":[]`, `"cap_add":["SYS_ADMIN"]`, "runner 12: cap_add is not empty"},
		{"devices", `"devices":[]`, `"devices":["/dev/kvm"]`, "runner 12: devices is not empty"},
		{"device_cgroup_rules", `"device_cgroup_rules":[]`, `"device_cgroup_rules":["c 1:3 mr"]`, "runner 12: device_cgroup_rules is not empty"},
		{"volumes_from", `"volumes_from":[]`, `"volumes_from":["other"]`, "runner 12: volumes_from is not empty"},
		{"cap_drop without NET_RAW", `"cap_drop":["NET_RAW"]`, `"cap_drop":[]`, "runner 12: cap_drop lacks NET_RAW"},
		{"network_mode host", `"network_mode":""`, `"network_mode":"host"`, "runner 12: network_mode is set"},
		{"remote docker host", `"host":""`, `"host":"tcp://10.0.0.1:2375"`, "runner 12: docker host is not the local daemon"},
		{"runtime socket bind", `"volumes":[]`, `"volumes":["/var/run/docker.sock:/var/run/docker.sock:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"root bind", `"volumes":[]`, `"volumes":["/:/host:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"cilockd state bind", `"volumes":[]`, `"volumes":["/var/lib/cilockd/x:/x:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"cilockd socket dir bind", `"volumes":[]`, `"volumes":["/run/cilockd:/s:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"writable bind", `"volumes":[]`, `"volumes":["/srv/data:/data"]`, "runner 12: a volume is not a read-only host bind"},
		{"dot alias of the socket dir", `"volumes":[]`, `"volumes":["/run/./cilockd:/s:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"dot alias of the config dir", `"volumes":[]`, `"volumes":["/etc/./cilockd:/cfg:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"dot alias of root", `"volumes":[]`, `"volumes":["/.:/host:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"dotdot alias of the socket dir", `"volumes":[]`, `"volumes":["/srv/../run/cilockd:/s:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"double-slash alias of the socket dir", `"volumes":[]`, `"volumes":["//run/cilockd:/s:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"parent of the socket dir", `"volumes":[]`, `"volumes":["/run:/s:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"parent of the config dir", `"volumes":[]`, `"volumes":["/etc:/e:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"grandparent of the state dir", `"volumes":[]`, `"volumes":["/var:/v:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"var/run alias of the socket dir", `"volumes":[]`, `"volumes":["/var/run/cilockd:/s:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"var/run alias of a runtime socket dir", `"volumes":[]`, `"volumes":["/var/run/containerd:/c:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"var/run parent", `"volumes":[]`, `"volumes":["/var/run:/s:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"dotdot alias of a docker socket", `"volumes":[]`, `"volumes":["/srv/../var/run/docker.sock:/d.sock:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"dot alias of a socket file", `"volumes":[]`, `"volumes":["/srv/x.sock/.:/x:ro"]`, "runner 12: a volume is not a read-only host bind"},
		{"named volume", `"volumes":[]`, `"volumes":["/cache"]`, "runner 12: a volume is not a read-only host bind"},
		{"cache_dir", `"cache_dir":""`, `"cache_dir":"/cache"`, "runner 12: the runner cache is enabled"},
		{"disable_cache false", `"disable_cache":true`, `"disable_cache":false`, "runner 12: the runner cache is enabled"},
		{"seccomp unconfined", `"security_opt":[]`, `"security_opt":["seccomp=unconfined"]`, "runner 12: security_opt seccomp=unconfined"},
		{"apparmor unconfined", `"security_opt":[]`, `"security_opt":["apparmor:unconfined"]`, "runner 12: security_opt apparmor:unconfined"},
		{"runtime off the allowlist", `"runtime":""`, `"runtime":"kata"`, "runner 12: runtime kata"},
		{"userns_mode host", `"userns_mode":""`, `"userns_mode":"host"`, "runner 12: userns_mode host"},
		{"FF_NETWORK_PER_BUILD", `"FF_NETWORK_PER_BUILD":true`, `"FF_NETWORK_PER_BUILD":false`, "runner 12: FF_NETWORK_PER_BUILD is not pinned true"},
		{"FF_USE_NATIVE_CONTAINER_STOP", `"FF_USE_NATIVE_CONTAINER_STOP":true`, `"FF_USE_NATIVE_CONTAINER_STOP":false`, "runner 12: FF_USE_NATIVE_CONTAINER_STOP is not pinned true"},
		{"FF_CONCRETE", `"FF_CONCRETE":false`, `"FF_CONCRETE":true`, "runner 12: FF_CONCRETE is not pinned false"},
		{"FF_CONCRETE unpinned", `"FF_CONCRETE":false,`, ``, "runner 12: FF_CONCRETE is not pinned false"},
		{"FF_SCRIPT_TO_STEP_MIGRATION", `"FF_SCRIPT_TO_STEP_MIGRATION":false`, `"FF_SCRIPT_TO_STEP_MIGRATION":true`, "runner 12: FF_SCRIPT_TO_STEP_MIGRATION is not pinned false"},
		{"FF_SUSPENDABLE_ENVIRONMENTS", `"FF_SUSPENDABLE_ENVIRONMENTS":false`, `"FF_SUSPENDABLE_ENVIRONMENTS":true`, "runner 12: FF_SUSPENDABLE_ENVIRONMENTS is not pinned false"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			r := h.send("gitlab/runner_hello/full", "", "", c.from, c.to).(ne.RunnerHelloResult)
			require.False(t, r.Hardened)
			require.Contains(t, r.Reason, c.want)
			// The rule comes first; the missing grant is the last reason.
			require.NotEqual(t, reasonNoGrant, r.Reason)
			require.Regexp(t, `; `+reasonNoGrant+`$`, r.Reason)
			// One mutation breaks one rule, and no reason carries the
			// separator itself (the VM run caught network_mode's did).
			require.Len(t, strings.Split(r.Reason, "; "), 2, r.Reason)
		})
	}
}

func TestHelloRulesThatPassSayNothing(t *testing.T) {
	for _, c := range []struct{ name, from, to string }{
		{"clean", `"shutdown_timeout_s":300`, `"shutdown_timeout_s":300`},
		{"shutdown_timeout just over", `"shutdown_timeout_s":300`, `"shutdown_timeout_s":131`},
		{"local docker socket", `"host":""`, `"host":"unix:///var/run/docker.sock"`},
		{"sysbox", `"runtime":""`, `"runtime":"sysbox-runc"`},
		{"runc", `"runtime":""`, `"runtime":"runc"`},
		{"read-only data bind", `"volumes":[]`, `"volumes":["/srv/mirrors:/mirrors:ro"]`},
		{"dot inside a data bind", `"volumes":[]`, `"volumes":["/srv/./mirrors:/mirrors:ro"]`},
		{"trailing slash on a data bind", `"volumes":[]`, `"volumes":["/srv/mirrors/:/mirrors:ro"]`},
		{"a sibling named like a forbidden dir", `"volumes":[]`, `"volumes":["/run-data/cilockd:/x:ro"]`},
		{"a confined profile", `"security_opt":[]`, `"security_opt":["no-new-privileges"]`},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			r := h.send("gitlab/runner_hello/full", "", "", c.from, c.to).(ne.RunnerHelloResult)
			require.Equal(t, reasonNoGrant, r.Reason)
		})
	}
}

func TestHelloNamesEveryRunner(t *testing.T) {
	h := newHarness(t)
	r := h.send("gitlab/runner_hello/shell-runner-beside-docker", "", "").(ne.RunnerHelloResult)
	require.Contains(t, r.Reason, "runner-config: runner 13: executor shell")
	require.NotContains(t, r.Reason, "runner 12:")
	r = h.send("gitlab/runner_hello/tagged-helper", "", "").(ne.RunnerHelloResult)
	require.Equal(t, "runner-config: the helper image is not pinned by digest; "+reasonNoGrant, r.Reason)
	// Every broken rule is named, not the first.
	r = h.send("gitlab/runner_hello/full", "", "", `"session_server":false`, `"session_server":true`,
		`"cap_add":[]`, `"cap_add":["NET_ADMIN"]`).(ne.RunnerHelloResult)
	require.Equal(t, "runner-config: session_server is configured; runner-config: runner 12: cap_add is not empty; "+reasonNoGrant, r.Reason)
}

// One fixture per job rule (§5.5, §6.3). The harness's grant hook says yes
// to everything, so only the rule under test can stop the job: a failing
// rule is never outvoted by the grant.
func TestJobBeginNamesEveryBrokenJobRule(t *testing.T) {
	cases := []struct{ name, from, to, want string }{
		{"privileged", `"use_case":{"privileged":false`, `"use_case":{"privileged":true`, "runner-use-case: privileged"},
		{"dind", `"dind":false`, `"dind":true`, "runner-use-case: dind"},
		{"docker_socket", `"docker_socket":false`, `"docker_socket":true`, "runner-use-case: docker_socket"},
		{"docker_host", `"docker_host":""`, `"docker_host":"tcp://docker:2375"`, "runner-use-case: docker_host"},
		{"fork", `"fork":false`, `"fork":true`, "runner-fork"},
		{"merge-request ref", `"ref":"main"`, `"ref":"refs/merge-requests/7/head"`, "runner-ref: merge request"},
		{"merge-request source", `"pipeline_source":"push"`, `"pipeline_source":"merge_request_event"`, "runner-ref: merge request"},
		{"shell executor", `"executor":"docker"`, `"executor":"shell"`, "runner-executor: shell"},
		{"steps path", `"path":"script"`, `"path":"steps"`, "runner-execution: path steps"},
		{"fetch strategy", `"git_strategy":"clone"`, `"git_strategy":"fetch"`, "runner-execution: git_strategy fetch"},
		{"FF_CONCRETE set by a job variable", `"FF_CONCRETE":false`, `"FF_CONCRETE":true`, "runner-execution: FF_CONCRETE is not pinned false"},
		{"FF_CONCRETE absent", `"FF_CONCRETE":false,`, ``, "runner-execution: FF_CONCRETE is not pinned false"},
		{"FF_NETWORK_PER_BUILD off", `"FF_NETWORK_PER_BUILD":true`, `"FF_NETWORK_PER_BUILD":false`, "runner-execution: FF_NETWORK_PER_BUILD is not pinned true"},
		{"cache restore", `"cache_restore":false`, `"cache_restore":true`, "runner-execution: cache_restore"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			r := h.send("gitlab/job_begin/artifactory", "", "", c.from, c.to).(ne.JobBeginResult)
			require.False(t, r.Hardened)
			require.Equal(t, c.want, r.Reason)
		})
	}
}

func TestJobBeginRulesAndGrantTogether(t *testing.T) {
	h := newHarness(t)
	r := h.send("gitlab/job_begin/artifactory", "", "").(ne.JobBeginResult)
	require.True(t, r.Hardened, "the clean vector under a yes grant")
	require.Empty(t, r.Reason)

	// Every broken rule, in the mock's order, then the grant's own reason.
	h.s.Hardened = nil
	r = h.send("gitlab/job_begin/artifactory", "", "", `"id":"123"`, `"id":"124"`,
		`"fork":false`, `"fork":true`, `"dind":false`, `"dind":true`, `"git_strategy":"clone"`, `"git_strategy":"none"`).(ne.JobBeginResult)
	require.False(t, r.Hardened)
	require.Equal(t, "runner-use-case: dind; runner-fork; runner-execution: git_strategy none; "+reasonNoGrant, r.Reason)

	// A grant that says no without a reason still names something.
	h.s.Hardened = func(ne.JobBegin) (bool, string) { return false, "" }
	r = h.send("gitlab/job_begin/artifactory", "", "", `"id":"123"`, `"id":"125"`).(ne.JobBeginResult)
	require.False(t, r.Hardened)
	require.NotEmpty(t, r.Reason)
}

// A bind source is judged by what it resolves to (#15338): a link to a
// forbidden directory, or a path under one, is refused like the directory;
// a link to a data directory, and a path Docker would create, are not.
func TestReadOnlyBindJudgesTheResolvedSource(t *testing.T) {
	dir := t.TempDir()
	if exposesForbidden(dir) { // a TMPDIR under /dev/shm is itself a forbidden bind
		var err error
		dir, err = os.MkdirTemp("/tmp", "readonlybind-")
		require.NoError(t, err)
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
	}
	data := filepath.Join(dir, "data")
	require.NoError(t, os.Mkdir(data, 0o755))
	require.NoError(t, os.Symlink("/dev", filepath.Join(dir, "devlink")))
	require.NoError(t, os.Symlink(data, filepath.Join(dir, "datalink")))
	require.NoError(t, os.Symlink(filepath.Join(dir, "absent"), filepath.Join(dir, "dangling")))
	for src, want := range map[string]bool{
		filepath.Join(dir, "devlink"):         false,
		filepath.Join(dir, "devlink", "shm"):  false,
		filepath.Join(dir, "datalink"):        true,
		filepath.Join(dir, "datalink", "new"): true,
		filepath.Join(dir, "dangling"):        false,
	} {
		require.Equal(t, want, readOnlyBind(src+":/m:ro"), src)
	}
}
