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

package nodeevidence

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	tHandle = "0123456789abcdef0123456789abcdef"
	tHex64  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tImage  = "registry.example.com/img@sha256:" + tHex64
)

func readRunner(t *testing.T, line string) (any, error) {
	t.Helper()
	return ReadRunnerRequest(strings.NewReader(line + "\n"))
}

func validJobBegin() string {
	return `{"v":2,"type":"job_begin","mode":"enforce","ci":"gitlab","runner_id":"12",` +
		`"job":{"id":"123","name":"build","stage":"build","project_id":"45","project_path":"g/p","pipeline_id":"678",` +
		`"pipeline_source":"push","ref":"main","ref_type":"branch","tag":false,"protected":true,"fork":false,` +
		`"sha":"0123456789abcdef0123456789abcdef01234567","config_path":".gitlab-ci.yml","timeout_s":3600},` +
		`"job_token":"glcbt-x","executor":"docker",` +
		`"use_case":{"privileged":false,"dind":false,"docker_socket":false,"docker_host":"","user":"1000:1000"},` +
		`"execution":{"path":"script","feature_flags":{"FF_NETWORK_PER_BUILD":true},"git_strategy":"clone","cache_restore":false},` +
		`"definition":{"image":"golang"},"variables":[{"name":"GOFLAGS"},{"name":"DEPLOY_KEY","masked":true}]}`
}

func TestRunnerRequestAcceptsTheDocumentedMessages(t *testing.T) {
	for _, line := range []string{
		validJobBegin(),
		`{"v":2,"type":"runner_hello","mode":"enforce","runner":{"version":"19.5.0-cilock.1","binary_sha256":"` + tHex64 + `","helper_image":"` + tImage + `"},` +
			`"config":{"session_server":false,"shutdown_timeout_s":300,"runners":[{"id":"12","executor":"docker","docker":{"privileged":false,"allowed_privileged_images":[],"allowed_privileged_services":[],"services_privileged":false,"cap_add":[],"cap_drop":["NET_RAW"],"devices":[],"device_cgroup_rules":[],"network_mode":"","volumes":[],"volumes_from":[],"cache_dir":"","disable_cache":true,"security_opt":[],"runtime":"","userns_mode":"","host":""},"feature_flags":{"FF_NETWORK_PER_BUILD":true}}]}}`,
		`{"v":2,"type":"resource_create","mode":"enforce","job_handle":"` + tHandle + `","kind":"volume","name":"runner-x-build"}`,
		`{"v":2,"type":"container_create","mode":"enforce","job_handle":"` + tHandle + `","role":"build","image":"` + tImage + `","entrypoint":[],"cmd":["sh"],"host_config":{"privileged":false,"cap_add":[],"cap_drop":["NET_RAW"],"devices":[],"device_cgroup_rules":[],"security_opt":[],"network_mode":"net-1","ipc_mode":"","pid_mode":"","userns_mode":"","runtime":"","binds":[],"volumes":[{"name":"runner-x-build","target":"/builds","reusable":false}],"volumes_from":[]}}`,
		`{"v":2,"type":"container_bound","mode":"enforce","job_handle":"` + tHandle + `","create_token":"` + tHandle + `","container_id":"` + tHex64 + `"}`,
		`{"v":2,"type":"stage_begin","mode":"enforce","job_handle":"` + tHandle + `","stage":"step_script","script_sha256":"` + tHex64 + `","containers":["` + tHex64 + `"]}`,
		`{"v":2,"type":"stage_end","mode":"enforce","job_handle":"` + tHandle + `","stage":"step_script","exit_code":0}`,
		`{"v":2,"type":"job_end","mode":"enforce","job_handle":"` + tHandle + `","status":"success","stages":["step_script"],"subjects":[{"name":"dist/app.tgz","fd":0},{"name":"reg/app","digest":{"sha256":"` + tHex64 + `"}}],"inputs":[]}`,
		`{"v":2,"type":"job_end","mode":"enforce","job_handle":"` + tHandle + `","status":"success","stages":[],"subjects":[],"inputs":[{"kind":"artifact","name":"job/122/dist.zip","digest":{"sha256":"` + tHex64 + `"}}]}`,
	} {
		_, err := readRunner(t, line)
		require.NoError(t, err, line)
	}
}

// Each row is an attacker or a confused runner sending something the design
// refuses. The row names the finding or ruling it covers.
func TestRunnerRequestRefuses(t *testing.T) {
	jb := validJobBegin()
	cases := []struct{ name, line string }{
		// §6.5 / courts schema ask 3: a token value never travels with the Artifactory reference.
		{"artifactory token value is an unknown member", strings.Replace(jb, `"variables"`, `"artifactory":{"token_id":"t1","expires_s":60,"token":"secret"},"variables"`, 1)},
		// §7, red team M4: variable values are never sent.
		{"a variable value is an unknown member", strings.Replace(jb, `{"name":"GOFLAGS"}`, `{"name":"GOFLAGS","value":"-trimpath"}`, 1)},
		// §5.4: protocol version 1 clients are refused, not upgraded.
		{"version 1", strings.Replace(jb, `"v":2`, `"v":1`, 1)},
		// red team H2: a mode other than enforce or observe.
		{"unknown mode", strings.Replace(jb, `"mode":"enforce"`, `"mode":"audit"`, 1)},
		// §5.4: a key named twice reads differently to different decoders.
		{"duplicate key", strings.Replace(jb, `"ci":"gitlab"`, `"ci":"gitlab","ci":"github"`, 1)},
		{"unknown type", `{"v":2,"type":"job_attach","mode":"enforce"}`},
		{"short commit", strings.Replace(jb, "0123456789abcdef0123456789abcdef01234567", "0123456", 1)},
		{"no definition", strings.Replace(jb, `"definition":{"image":"golang"},`, ``, 1)},
		// Codex on #14902: JSON null decodes as present; a null required member
		// decodes to a permissive zero value. Every required object is covered.
		{"null definition", strings.Replace(jb, `"definition":{"image":"golang"}`, `"definition":null`, 1)},
		{"definition not an object", strings.Replace(jb, `"definition":{"image":"golang"}`, `"definition":"x"`, 1)},
		{"null use_case", strings.Replace(jb, `"use_case":{"privileged":false,"dind":false,"docker_socket":false,"docker_host":"","user":"1000:1000"}`, `"use_case":null`, 1)},
		{"null execution", strings.Replace(jb, `"execution":{"path":"script","feature_flags":{"FF_NETWORK_PER_BUILD":true},"git_strategy":"clone","cache_restore":false}`, `"execution":null`, 1)},
		{"null job", strings.Replace(jb, `"job":{`, `"job":null,"x":{`, 1)},
		{"absent use_case", strings.Replace(jb, `"use_case":{"privileged":false,"dind":false,"docker_socket":false,"docker_host":"","user":"1000:1000"},`, ``, 1)},
		{"null host_config", `{"v":2,"type":"container_create","mode":"enforce","job_handle":"` + tHandle + `","role":"build","image":"` + tImage + `","entrypoint":[],"cmd":[],"host_config":null}`},
		{"absent host_config", `{"v":2,"type":"container_create","mode":"enforce","job_handle":"` + tHandle + `","role":"build","image":"` + tImage + `","entrypoint":[],"cmd":[]}`},
		{"null hello config", `{"v":2,"type":"runner_hello","mode":"enforce","runner":{"version":"v","binary_sha256":"` + tHex64 + `","helper_image":"` + tImage + `"},"config":null}`},
		{"absent exit_code", `{"v":2,"type":"stage_end","mode":"enforce","job_handle":"` + tHandle + `","stage":"s"}`},
		// §5.5: an image named by tag, not digest.
		{"create with a tagged image", `{"v":2,"type":"container_create","mode":"enforce","job_handle":"` + tHandle + `","role":"build","image":"golang:1.24","entrypoint":[],"cmd":[],"host_config":{}}`},
		// §5.5: exactly one of script_sha256 or steps.
		{"stage with script and steps", `{"v":2,"type":"stage_begin","mode":"enforce","job_handle":"` + tHandle + `","stage":"s","script_sha256":"` + tHex64 + `","steps_sha256":"` + tHex64 + `","steps":[{"name":"a","ref":""}],"containers":["` + tHex64 + `"]}`},
		{"stage with neither", `{"v":2,"type":"stage_begin","mode":"enforce","job_handle":"` + tHandle + `","stage":"s","containers":["` + tHex64 + `"]}`},
		{"subject with fd and digest", `{"v":2,"type":"job_end","mode":"enforce","job_handle":"` + tHandle + `","status":"success","stages":[],"subjects":[{"name":"a","fd":0,"digest":{"sha256":"` + tHex64 + `"}}],"inputs":[]}`},
		{"subject with a negative fd", `{"v":2,"type":"job_end","mode":"enforce","job_handle":"` + tHandle + `","status":"success","stages":[],"subjects":[{"name":"a","fd":-1}],"inputs":[]}`},
		{"subject with a malformed digest", `{"v":2,"type":"job_end","mode":"enforce","job_handle":"` + tHandle + `","status":"success","stages":[],"subjects":[{"name":"a","digest":{"sha256":"invalid"}}],"inputs":[]}`},
		{"subject with an uppercase digest", `{"v":2,"type":"job_end","mode":"enforce","job_handle":"` + tHandle + `","status":"success","stages":[],"subjects":[{"name":"a","digest":{"sha256":"` + strings.ToUpper(tHex64) + `"}}],"inputs":[]}`},
		{"subject with another algorithm beside sha256", `{"v":2,"type":"job_end","mode":"enforce","job_handle":"` + tHandle + `","status":"success","stages":[],"subjects":[{"name":"a","digest":{"sha256":"` + tHex64 + `","md5":"x"}}],"inputs":[]}`},
		{"subject digest under another algorithm", `{"v":2,"type":"job_end","mode":"enforce","job_handle":"` + tHandle + `","status":"success","stages":[],"subjects":[{"name":"a","digest":{"sha1":"` + tHex64[:40] + `"}}],"inputs":[]}`},
		{"input with a malformed digest", `{"v":2,"type":"job_end","mode":"enforce","job_handle":"` + tHandle + `","status":"success","stages":[],"subjects":[],"inputs":[{"kind":"artifact","name":"a","digest":{"sha256":"invalid"}}]}`},
		{"input with no name", `{"v":2,"type":"job_end","mode":"enforce","job_handle":"` + tHandle + `","status":"success","stages":[],"subjects":[],"inputs":[{"kind":"artifact","name":"","digest":{"sha256":"` + tHex64 + `"}}]}`},
		{"bad handle", `{"v":2,"type":"stage_end","mode":"enforce","job_handle":"XYZ","stage":"s","exit_code":0}`},
		{"resource kind", `{"v":2,"type":"resource_create","mode":"enforce","job_handle":"` + tHandle + `","kind":"secret","name":"x"}`},
		{"trailing data", jb + ` {}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readRunner(t, tc.line)
			require.Error(t, err)
		})
	}
}

func TestRunnerRequestOverCapIsRefusedBeforeDecoding(t *testing.T) {
	line := `{"v":2,"type":"job_begin","pad":"` + strings.Repeat("a", RunnerLineCap) + `"}`
	_, err := readRunner(t, line)
	require.ErrorContains(t, err, "over")
}

func TestRunnerRefusalCodesAreUniqueAndPrefixed(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range RunnerRefusalCodes {
		require.True(t, strings.HasPrefix(c, "runner-"), c)
		require.False(t, seen[c], "duplicate %s", c)
		seen[c] = true
	}
	require.True(t, slices.Contains(RunnerRefusalCodes, RefuseRunnerResource))
	require.True(t, slices.Contains(RunnerRefusalCodes, RefuseRunnerCache))
}
