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

package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// envVar is one environment variable cilock reads, as `cilock help
// environment` lists it.
type envVar struct {
	Name    string
	Purpose string
}

// envRegistry is every environment variable cilock defines or honours by
// name (design CLI-7): its own CILOCK_, CILOCKD_ and JUDGE_ names, the legacy
// witness and aflock names it still reads, and the conventions it follows.
// TestEnvRegistryCoversEverySource fails when non-test code in cilock,
// platformauth or attestation names a CILOCK_, CILOCKD_ or JUDGE_ variable
// that is not here; the names plugins read are listed by hand. CI-provider
// variables (GITHUB_*, GITLAB_CI, CI_*, ...) are read
// to detect the CI and recorded by attestors; the topic says so in one line
// instead of listing each.
var envRegistry = []envVar{
	{"AFLOCK_KEY_PASSPHRASE", "Passphrase for an encrypted --signer-file key when no passphrase file is given."},
	{"BROWSER", `"none" prints the login URL instead of opening a browser, and makes agent enroll use the device flow.`},
	{"CILOCKD_LISTEN", "Listen address for `cilock -d` when --listen is not given; the init unit sets it."},
	{"CILOCKD_PLATFORM_URL", "Platform the daemon was installed for; the init unit sets it."},
	{"CILOCKD_RUN", "Set by a compute workspace box (cilock node box-step) to the run nonce; the step records it through --env-capture-allowlist."},
	{"CILOCK_ARCHIVISTA_ID_TOKEN", "GitLab CI: the documented id_tokens name for the Archivista audience. Any name works; this one wins a tie."},
	{"CILOCK_BPF_COMPILE", `Hardening (Linux): "off" forbids compiling the eBPF object with the clang and bpftool on PATH when the built-in one does not load; the load failure stands. On when unset; any other value is read as off. Always off under file capabilities.`},
	{"CILOCK_COLLECTION_DIR", "Set by the node shim inside a launch: where a node-signed collection is written."},
	{"CILOCK_COMPILED_REGO", `Development only: "1" evaluates policy Rego with the compiled backend where it supports the policy set, falling back to the interpreter, for measurement. Off unless set.`},
	{"CILOCK_DEV_BPF_OBJECT_PATH", "Development only (Linux): load the eBPF object from this file instead of the embedded one."},
	{"CILOCK_DEV_BPF_REBUILD", "Deprecated: the old name of CILOCK_BPF_COMPILE, read when that is unset, with a warning."},
	{"CILOCK_DEV_BPF_SKIP_PROGRAMS", "Development only (Linux): comma-separated eBPF programs to leave out of the load."},
	{"CILOCK_DEV_DISABLE_SURVIVOR_WALK", "Retired: no effect. The walk for product files that outlive the traced command always runs."},
	{"CILOCK_DIAGNOSE", "The environment form of --diagnose: eBPF diagnostics on stderr (Linux)."},
	{"CILOCK_DIST_BASE", "Base URL for the update check and install command, for a mirror of cilock.dev."},
	{"CILOCK_EBPF_EVENTS_RINGBUF_BYTES", "Tuning (Linux): size of the eBPF events ring buffer, rounded down to a power of two."},
	{"CILOCK_EDITOR_EXTENSIONS_HOME", "Home directory the editor-extensions attestor reads extension dirs under, instead of the user's; relative to the working directory."},
	{"CILOCK_EXPERIMENTAL_DAEMON", `"1" adds the experimental cilock daemon commands.`},
	{"CILOCK_EXPERIMENTAL_NODE", `"1" adds the experimental node launcher commands (Linux).`},
	{"CILOCK_EXPERIMENTAL_COMPUTE", `"1" adds run --remote, the Pushgate compute client, which the platform's grant request does not yet accept a CLI credential for (c6e.md C6E-D10).`},
	{"CILOCK_FANOTIFY", "fanotify product capture (Linux): auto, 1/on (required) or off; --hardening sets it when unset."},
	{"CILOCK_FANOTIFY_MAX_DIGESTS", "Tuning (Linux): cap on the fanotify digest map (default 200000)."},
	{"CILOCK_FANO_IGNORE_ONCE", "Retired: no effect. fanotify hashes a file the build cannot rewrite once, and again after it is modified."},
	{"CILOCK_FSVERITY", "fs-verity sealing of products (Linux): auto, 1/on (required) or off; --hardening sets it when unset."},
	{"CILOCK_HASH_WORKERS", "Tuning (Linux): number of eBPF hashing workers."},
	{"CILOCK_ID_TOKEN", "GitLab CI: the documented id_tokens name for any other audience. Any name works; this one wins a tie."},
	{"CILOCK_LAUNCH_ID", "Set by the node shim inside a launch: the launch the node signer must serve."},
	{"CILOCK_LOGIN_ID_TOKEN", "GitLab CI: the documented id_tokens name for the login audience. Any name works; this one wins a tie."},
	{"CILOCK_MAX_ATTESTATION_BYTES", "Attestation size limit when the flag is not set; 0 turns the limit off."},
	{"CILOCK_NODE_SIGN_SOCKET", `Set by the node shim inside a launch: run and attest sign through the node's socket; refused unless CILOCK_EXPERIMENTAL_NODE is "1".`},
	{"CILOCK_NODE_SPIFFE", `Set to "1" on a node: sign launch receipts under the node's SPIFFE leaf and refuse a launch without one (node-identity). Off unless set.`},
	{"CILOCK_NO_EMBEDDED_TRUST", "Any value ignores the policy trust built into this binary, as --no-embedded-trust does."},
	{"CILOCK_NO_TELEMETRY", "1, true, yes or on turns usage telemetry off (DO_NOT_TRACK does too)."},
	{"CILOCK_PAGEFAULT_DEBUG", `Development only: comma list of verify memory traces on stderr. "1" reports page-fault input placeholders and heap peaks; "phases" prints a memory line per verify stage and forces a collection at each, so timings change.`},
	{"CILOCK_PAGEFAULT_INPUT", `Development only: "1" hydrates the traces verify reads as page-fault (lazy) input instead of typed structs, for measurement. Off unless set.`},
	{"CILOCK_PIV_DEBUG", "Development only: PC/SC debug logging for the PIV signer on stderr."},
	{"CILOCK_PLATFORM_URL", "Selects the platform among enrolled agents for git signing and verify; cilock also sets it for its own attestors."},
	{"CILOCK_POLICY_HARDENING", "Policy-verification hardening when --policy-hardening is not given: enforce, the default and the only mode. warn is retired: it warns and still enforces."},
	{"CILOCK_PTRACE_ASYNC_HASH", "Retired: no effect. The ptrace tracer hashes off its own thread, with the process held."},
	{"CILOCK_PTRACE_STATS", "Development only (Linux): file the ptrace tracer writes a JSON profile of its own work to."},
	{"CILOCK_REGO_MEMORY_BUDGET", "Tuning: how far the live heap may grow during one policy Rego evaluation before it is cancelled (default 1 GiB). A byte count with an optional k, m or g suffix; zero or anything unparsable keeps the default."},
	{"CILOCK_SESSION_ID", "The id of an open coding-agent session of the enrolled agent: cilock session start makes a harness started under it a child of that session, and cilock session current and attested actions use it only when no harness session id (CLAUDE_CODE_SESSION_ID, CODEX_THREAD_ID) is set."},
	{"CILOCK_SESSION_KEY_FILE", "Path to an ALPS 2 session key used as the Fulcio signing key instead of an ephemeral one."},
	{"CILOCK_SESSION_TTL", "Lifetime (a Go duration) for a stored session whose token has no expiry; default 720h."},
	{"CILOCK_SETTLE_PROBE", "Retired: no effect. The settle window is measured on each filesystem."},
	{"CILOCK_SKIP_VERSION_CHECK", "1 or true (any case) turns the daily update check off."},
	{"CILOCK_STATE_DIR", "An existing canonical absolute 0700 directory that holds the session and agent credential stores."},
	{"CILOCK_SUMMARY", "Run summary when --summary is not given: full, short or none."},
	{"CILOCK_TRACEE_USER", `Linux, tracing as root: <uid>:<gid> runs the traced build as that user; "inherit" keeps cilock's root and capabilities for it. Unset, a root tracer starts the build with no capabilities. Recorded in _meta.host.tracee.`},
	{"CILOCK_TRACE_MODE", "Tracer backend (Linux): ebpf, ptrace or auto; --capture-mode trace:<backend> is the documented form."},
	{"DO_NOT_TRACK", "Turns usage telemetry off, as CILOCK_NO_TELEMETRY does."},
	{"GH_TOKEN", "GitHub API token for the github-review attestor; wins over GITHUB_TOKEN."},
	{"GITHUB_TOKEN", "GitHub API token for the github-review attestor when GH_TOKEN is unset."},
	{"GITLAB_REVIEW_TOKEN", "read_api token for the gitlab-review attestor."},
	{"JFROG_ACCESS_TOKEN", "JFrog token for cilock attach to JFrog Evidence."},
	{"JFROG_CLI_HOME_DIR", "Where the jf CLI keeps its config (default ~/.jfrog)."},
	{"JFROG_URL", "JFrog URL when --jfrog-url is not given."},
	{"JUDGE_DISABLE_KEYRING", "Retired with JUDGE_SHARED_SESSION: no effect in cilock, which has no keyring-backed session store."},
	{"JUDGE_SESSION_TTL", "Shortens, never lengthens, the fallback lifetime of a --token login credential that has no expiry."},
	{"JUDGE_SHARED_SESSION", "Retired: no effect. cilock keeps credentials in its own store; the store shared with jctl was never turned on and is removed."},
	{noColorEnv, "Any non-empty value turns coloured log output off, as --no-color does."},
	{"WITNESS_GCP_JWKS_URL", "Overrides the GCP JWKS URL the gcp-iit attestor uses."},
	{"WITNESS_GITHUB_JWKS_URL", "Overrides the GitHub Actions JWKS URL the github attestor uses."},
	{"WITNESS_GITLAB_JWKS_URL", "Overrides the GitLab JWKS URL the gitlab attestor uses."},
	{"WITNESS_KEY_PASSPHRASE", "Deprecated: fallback for AFLOCK_KEY_PASSPHRASE."},
	{"WITNESS_LOCKFILES_SEARCH_PATHS", "Default search paths for the lockfiles attestor."},
}

// environmentTopicCmd is `cilock help environment`, rendered from envRegistry.
func environmentTopicCmd() *cobra.Command {
	var b strings.Builder
	b.WriteString("Environment variables cilock reads:\n\n")
	for _, v := range envRegistry {
		fmt.Fprintf(&b, "  %s\n      %s\n", v.Name, v.Purpose)
	}
	b.WriteString(`
cilock also reads the variables each CI provider sets (GITHUB_*, GITLAB_CI,
CI_*, CIRCLECI, BUILDKITE, JENKINS_URL, CODEBUILD_*, ...) to detect where it
runs, and attestors record them; and coding-agent markers (CLAUDECODE,
CODEX_THREAD_ID, OPENCODE) for cilock skill install and the alps-evidence
attestor.`)
	return &cobra.Command{
		Use:               "environment",
		Short:             "The environment variables cilock reads",
		Long:              b.String(),
		DisableAutoGenTag: true,
	}
}

// listedEnv is the names `cilock help environment` prints, read back from
// the rendering so the surface fact is what a user sees.
func listedEnv() []string {
	var names []string
	for _, line := range strings.Split(environmentTopicCmd().Long, "\n") {
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") {
			names = append(names, strings.TrimSpace(line))
		}
	}
	return names
}
