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

// Package catalog is the one list of cilockd refusal codes: for each code,
// who can change the answer, whether an unchanged retry can, the plain first
// line a human reads, and the remedy (docs/design/cilockd/cilock-d.md §8.2,
// D0). The three design tables drifted apart and the drift was found only by
// joining them by hand (docs/design/cilockd/README.md); catalog_test.go is
// that join, run on every change, against the code that emits each refusal
// and against the tables.
package catalog

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// LinePrefix starts the machine-readable line, parsed the way
// `pushgate-challenge:` is (cilockd.md §4.5).
const LinePrefix = "cilockd-refusal: "

// Actors (cilockd.md §4.5 field rules): who can change the answer.
const (
	ActorAgent    = "agent"
	ActorHuman    = "human"
	ActorOperator = "operator"
	ActorNone     = "none"
)

// Bindings more than one code names as its failed_binding.
const (
	bindingCallerIdentity = "caller-identity"
	bindingRequest        = "request"
	bindingPrincipal      = "principal"
	// bindingInstall is failed_binding for every refusal from the install
	// and uninstall plans.
	bindingInstall = "install"
	// bindingJob and bindingContainer are the runner socket's job and
	// container refusals (cilockd-slsa-build-l3.md section 5.4).
	bindingJob       = "job"
	bindingContainer = "container"
	// bindingPolicy and bindingRunner are the CI tools' policy and run-backend refusals.
	bindingPolicy = "policy"
	bindingRunner = "runner"
)

// outageWait is the wait the catalog states for a refusal whose emitter names
// none: a platform or GitLab that did not answer, or a launch's one signing
// slot that stayed taken. It is the 30s cilockd-ux.md section 5.6 gives the
// human for an unreadable enrollment ceremony, the other outage a retry once
// clears.
const outageWait = 30 * time.Second

// protocolVersion is the Cilockd-Protocol a rendered object carries.
const protocolVersion = 1

// Entry is one refusal code.
type Entry struct {
	Code  string
	Actor string
	// Binding is failed_binding: the dimension of the request that failed.
	Binding string
	// Evaluated false means the daemon never judged the request; it always
	// pairs with ActorNone.
	Evaluated bool
	// RetryWithoutChanges true means wait until retry_after, once; it
	// appears only with ActorNone.
	RetryWithoutChanges bool
	// RetryAfter is the wait Render puts in retry_after, as the instant it
	// ends, when the emitter names none. It is positive exactly when
	// RetryWithoutChanges is true (cilockd.md section 4.5: retry true
	// appears only with a retry_after).
	RetryAfter time.Duration
	// FirstLine is the one plain sentence printed before the
	// cilockd-refusal: line. It is the answer a human reads, so it is never
	// empty and never more than one line.
	FirstLine string
	// Remedy is an existing command, or "no client action; <actor>: <what>".
	Remedy string
}

var entries = []Entry{
	{
		Code: "daemon-caller-unregistered", Actor: ActorHuman, Binding: bindingPrincipal, Evaluated: true,
		FirstLine: "this uid has no registration entry on this machine; enroll the agent with cilock enroll agent --tenant <tenant-uuid>",
		Remedy:    "cilock enroll agent --tenant <tenant-uuid> (the human completes it in the browser)",
	},
	{
		Code: "daemon-client-version", Actor: ActorHuman, Binding: "protocol", Evaluated: true,
		FirstLine: "this client does not speak the daemon's protocol; upgrade the client or the daemon so both speak Cilockd-Protocol: 1",
		Remedy:    "curl -fsSL https://cilock.dev/install.sh | sh for the client; cilock daemon upgrade (operator) for the daemon",
	},
	{
		Code: "daemon-content-type-refused", Actor: ActorAgent, Binding: "content-type", Evaluated: true,
		FirstLine: "a request with a body must be Content-Type: application/json",
		Remedy:    "fix the client configuration to send Content-Type: application/json",
	},
	{
		Code: "daemon-host-refused", Actor: ActorAgent, Binding: "host", Evaluated: true,
		FirstLine: "the Host header is not a loopback name with port 7717; point the client at http://127.0.0.1:7717",
		Remedy:    "fix the client configuration to use http://127.0.0.1:7717",
	},
	{
		Code: "daemon-identity-selftest-failed", Actor: ActorOperator, Binding: bindingCallerIdentity, Evaluated: true,
		FirstLine: "cilockd cannot identify callers on this host, so it signs nothing and answers only status",
		Remedy:    "no client action; operator: cilock daemon upgrade when a release names this OS build, else file the OS build",
	},
	{
		Code: "daemon-install-account-conflict", Actor: ActorOperator, Binding: bindingInstall, Evaluated: true,
		FirstLine: "an account or group named _cilockd exists but is not the role account install creates",
		Remedy:    "no client action; operator: remove the _cilockd account and group or give both one id in 450-499, then cilock daemon install",
	},
	{
		Code: "daemon-install-needs-admin", Actor: ActorOperator, Binding: bindingInstall, Evaluated: true,
		FirstLine: "cilock daemon install and uninstall change system accounts and system directories, so they run only as root",
		Remedy:    "no client action; operator: run the install through the system authorization dialog, or as root",
	},
	{
		Code: "daemon-install-unsafe-path", Actor: ActorOperator, Binding: bindingInstall, Evaluated: true,
		FirstLine: "a path cilockd install writes as root is a symlink, a second name of another file, or under a directory another account can write",
		Remedy:    "no client action; operator: remove the named entry, or make every directory above it root-owned and not group- or other-writable, then rerun the install",
	},
	{
		Code: "daemon-listen-not-loopback", Actor: ActorOperator, Binding: "listener", Evaluated: true,
		FirstLine: "cilockd binds only 127.0.0.1:7717; a non-loopback bind is refused, never served",
		Remedy:    "no client action; operator: fix --listen or CILOCKD_LISTEN",
	},
	{
		Code: "daemon-peer-identity-unavailable", Actor: ActorHuman, Binding: bindingCallerIdentity, Evaluated: true,
		FirstLine: "cilockd could not identify the caller of this connection; reconnect, and run cilock daemon status if it persists",
		Remedy:    "no client action; human: cilock daemon status shows the refusal reason",
	},
	{
		Code: "daemon-origin-refused", Actor: ActorHuman, Binding: "origin", Evaluated: true,
		FirstLine: "a request carrying a foreign Origin is a browser page talking to cilockd; close the page, or fix the client's Origin",
		Remedy:    "close the browser page that made the request, or fix the client's Origin",
	},
	{
		Code: "daemon-request-schema", Actor: ActorAgent, Binding: bindingRequest, Evaluated: true,
		FirstLine: "the request carries an argument cilockd does not accept; the argument is named",
		Remedy:    "fix the request: drop or correct the named argument",
	},
	{
		Code: "daemon-tool-deferred-custody", Actor: ActorOperator, Binding: "daemon-custody", Evaluated: true,
		FirstLine: "this tool runs caller code, signs, or uses a credential, so cilockd serves it only once it holds custody",
		Remedy:    "no client action; operator: upgrade to a cilockd release whose status capabilities name the tool",
	},
	{
		Code: "daemon-output-incomplete", Actor: ActorOperator, Binding: "output", Evaluated: true,
		FirstLine: "the command ran, but a process it started still held its output when the call ended, so the answer is not complete",
		Remedy:    "no client action; operator: file the tool, since a live command must not leave a process holding its output",
	},
	{
		Code: "daemon-call-deadline", Actor: ActorOperator, Binding: "deadline", Evaluated: true,
		FirstLine: "the command did not finish inside the daemon's per-call deadline, so it has no answer",
		Remedy:    "no client action; operator: cilock doctor shows whether the daemon reaches the platform",
	},
	{
		Code: "daemon-platform-url-refused", Actor: ActorAgent, Binding: "platform", Evaluated: true,
		FirstLine: "cilockd reaches only the platform it was installed with; the platform URL the call named is refused",
		Remedy:    "drop --platform-url, or name the installed platform; the operator sets it with CILOCKD_PLATFORM_URL",
	},
	// The CI tools (cilockd-mcp-ci.md section 6), answered on ci_steps, ci_run and ci_result.
	{
		Code: "ci-workspace", Actor: ActorOperator, Binding: "workspace", Evaluated: true,
		FirstLine: "this directory is not in a registered workspace with a repository binding, so cilockd read no gate",
		Remedy:    "no client action; operator: register the workspace, then retry",
	},
	{
		Code: "ci-gate-unreadable", Actor: ActorOperator, Binding: bindingPolicy, Evaluated: true,
		FirstLine: "cilockd could not read this repository's assigned gate, so it ran nothing",
		Remedy:    "no client action; operator: cilock doctor shows whether the daemon reaches the platform",
	},
	{
		Code: "ci-no-gate", Actor: ActorHuman, Binding: bindingPolicy, Evaluated: true,
		FirstLine: "no policy is assigned to this repository, so there is no step to run",
		Remedy:    "no client action; human: assign a policy to the repository in Pushgate",
	},
	{
		Code: "ci-policy-unverified", Actor: ActorHuman, Binding: bindingPolicy, Evaluated: true,
		FirstLine: "the assigned policy did not verify against the platform, so cilockd ran nothing from it",
		Remedy:    "no client action; human: re-publish the policy signed by a person at AAL2",
	},
	{
		Code: "ci-step-unknown", Actor: ActorAgent, Binding: "step", Evaluated: true,
		FirstLine: "the assigned gate has no step by that name",
		Remedy:    "call ci_steps and name one of its steps",
	},
	{
		Code: "ci-step-not-runnable", Actor: ActorHuman, Binding: "step", Evaluated: true,
		FirstLine: "the policy pins this step in a way cilockd cannot prove exact, so it does not run it",
		Remedy:    "no client action; human: rewrite the step to the exact-equality command template",
	},
	{
		Code: "ci-tree-dirty", Actor: ActorAgent, Binding: "tree", Evaluated: true,
		FirstLine: "the working tree is not the committed tree, and a dirty run cannot satisfy the gate",
		Remedy:    "commit or discard the working tree changes, then ci_run again",
	},
	{
		Code: "ci-no-runner", Actor: ActorOperator, Binding: bindingRunner, Evaluated: true,
		FirstLine: "this cilockd has no run backend configured",
		Remedy:    "no client action; operator: upgrade to a cilockd with a run backend",
	},
	{
		Code: "ci-busy", Actor: ActorAgent, Binding: bindingRunner, Evaluated: true,
		FirstLine: "too many of your runs are live",
		Remedy:    "ci_result on a live run, then ci_run again",
	},
	{
		Code: "ci-run-unknown", Actor: ActorAgent, Binding: "run", Evaluated: true,
		FirstLine: "no run by that id belongs to you",
		Remedy:    "call ci_run and use the run_id it returns",
	},
	{
		Code: "ci-start-failed", Actor: ActorOperator, Binding: bindingRunner, Evaluated: true,
		FirstLine: "the run backend did not accept the run",
		Remedy:    "no client action; operator: cilock node status, then retry",
	},
	// The ALPS 2 node signer's refusals (alps2-node-signer.md section 8),
	// answered on /run/cilock-launch/<user>/sign.sock. Codes are spelled in
	// nodeevidence.SignerRefusalCodes; TestJoinCatalogWithNodeSigner joins them.
	{
		Code: "node-signer-unreachable", Actor: ActorOperator, Binding: "transport", Evaluated: true,
		FirstLine: "the node signer for this launch is not answering, so nothing was signed",
		Remedy:    "no client action; operator: cilock node status, then restart the node and launch again",
	},
	{
		Code: "node-signer-peer", Actor: ActorAgent, Binding: bindingCallerIdentity, Evaluated: true,
		FirstLine: "the node signs only for a process inside this launch's unit, as its user, during its invocation",
		Remedy:    "run cilock run inside the launched agent's unit",
	},
	{
		Code: "node-signer-oversize", Actor: ActorAgent, Binding: bindingRequest, Evaluated: true,
		FirstLine: "the statement is larger than the node signs for its kind: a collection over max_statement_bytes in sign.info, or a file inventory over its own ceiling",
		Remedy:    "narrow what the collection records so it fits; the node's message names the size and the limit",
	},
	{
		Code: "node-signer-request", Actor: ActorAgent, Binding: bindingRequest, Evaluated: true,
		FirstLine: "the sign request is malformed: an unknown member, a duplicate key, trailing data, or not an in-toto v1 statement",
		Remedy:    "fix the client; cilock run builds a well-formed request",
	},
	{
		Code: "node-signer-type", Actor: ActorAgent, Binding: "payload-type", Evaluated: true,
		FirstLine: "the node signs only in-toto attestation collections and their file inventories; this payload or predicate type is refused",
		Remedy:    "sign only collections through the node; policies, receipts and provenance are never signed here",
	},
	{
		Code: "node-signer-binding", Actor: ActorAgent, Binding: "launch-receipt", Evaluated: true,
		FirstLine: "the statement or request does not name exactly this launch's receipt",
		Remedy:    "carry exactly one launch-receipt subject with this launch's receipt gitoid, as sign.info names it",
	},
	{
		Code: "node-signer-launch-ended", Actor: ActorHuman, Binding: "launch", Evaluated: true,
		FirstLine: "this launch's unit has ended, so its signer no longer signs",
		Remedy:    "cilock launch starts a new launch with its own signer",
	},
	{
		Code: "node-signer-quota", Actor: ActorHuman, Binding: "quota", Evaluated: true,
		FirstLine: "this launch has used all the signatures one launch may have",
		Remedy:    "cilock launch starts a new launch with its own quota",
	},
	{
		Code: "node-signer-busy", RetryAfter: outageWait, Actor: ActorNone, Binding: "quota", Evaluated: true, RetryWithoutChanges: true,
		FirstLine: "another sign request from this launch is in flight; the node signs one at a time",
		Remedy:    "no client action; none: retry once the request in flight has answered",
	},
	{
		Code: "node-signer-identity", Actor: ActorHuman, Binding: bindingPrincipal, Evaluated: true,
		FirstLine: "the node could not obtain a signing identity for this agent's principal",
		Remedy:    "no client action; human: as the node account, CILOCK_STATE_DIR=/var/lib/cilockd/node/agent cilock agent status names the principal, which may need re-confirming or re-enrolling",
	},
	{
		Code: "node-signer-timestamp", RetryAfter: outageWait, Actor: ActorNone, Binding: "timestamp", Evaluated: true, RetryWithoutChanges: true,
		FirstLine: "the timestamp authority did not answer, and the node returns no untimestamped envelope",
		Remedy:    "no client action; none: retry once the platform's timestamp authority answers",
	},
	{
		Code: "node-signer-upload", RetryAfter: outageWait, Actor: ActorNone, Binding: "upload", Evaluated: true, RetryWithoutChanges: true,
		FirstLine: "the signed envelope could not be stored, so the node discarded it and returns nothing",
		Remedy:    "no client action; none: retry once the platform accepts uploads",
	},
	{
		Code: "node-signer-disabled", Actor: ActorOperator, Binding: "environment", Evaluated: true,
		FirstLine: "CILOCK_NODE_SIGN_SOCKET is set but the experimental node gate is off, so cilock run refuses rather than ignore it",
		Remedy:    "no client action; operator: install a node whose unit template sets CILOCK_EXPERIMENTAL_NODE=1",
	},
	{
		Code: "node-signer-stale-session-key", Actor: ActorOperator, Binding: "environment", Evaluated: true,
		FirstLine: "CILOCK_SESSION_KEY_FILE is set, which only a retired node shim does; the session key now stays in the node",
		Remedy:    "no client action; operator: upgrade cilock on the node so the shim no longer writes a session key",
	},
	{
		Code: "node-signer-throttled", RetryAfter: outageWait, Actor: ActorNone, Binding: bindingPrincipal, Evaluated: true, RetryWithoutChanges: true,
		FirstLine: "the platform is rate-limiting this node's credential exchanges, so the node did not ask it for a signing identity",
		Remedy:    "no client action; none: retry at retry_after, the end of the wait the platform named",
	},
	// The CI runner socket's refusals (cilockd-slsa-build-l3.md section 5.4),
	// answered on /run/cilockd/runner.sock. Codes are spelled in
	// nodeevidence.RunnerRefusalCodes; TestJoinCatalogWithRunnerSocket joins them.
	{
		Code: "runner-peer", Actor: ActorOperator, Binding: "caller-identity", Evaluated: true,
		FirstLine: "the runner socket answers only the enrolled runner unit's main process, as root, in its system cgroup",
		Remedy:    "no client action; operator: run the runner as the system unit /etc/cilockd/runners names, and make every call from its main process",
	},
	{
		Code: "runner-request", Actor: ActorOperator, Binding: "request", Evaluated: true,
		FirstLine: "the runner request is malformed: an unknown or missing member, a duplicate key, a wrong type, or a refused value",
		Remedy:    "no client action; operator: the runner and cilockd disagree on the wire; check both against the shared runner vectors",
	},
	{
		Code: "runner-job-live", Actor: ActorOperator, Binding: bindingJob, Evaluated: true,
		FirstLine: "a job with this runner and job id is already live on this node",
		Remedy:    "no client action; operator: end the live job with job_end, or wait for its handle to expire",
	},
	{
		Code: "runner-job-unknown", Actor: ActorOperator, Binding: bindingJob, Evaluated: true,
		FirstLine: "no live job has this handle: it ended, expired or was never issued",
		Remedy:    "no client action; operator: the runner must begin the job again; nothing it reported for the old handle is kept",
	},
	{
		Code: "runner-job-unverified", Actor: ActorOperator, Binding: bindingJob, Evaluated: true,
		FirstLine: "the CI platform's own record of the job does not match what the runner reported",
		Remedy:    "no client action; operator: the runner reported other job facts than the platform holds for its token",
	},
	{
		Code: "runner-gitlab-unavailable", RetryAfter: outageWait, Actor: ActorNone, Binding: "platform", Evaluated: true, RetryWithoutChanges: true,
		FirstLine: "GitLab did not answer the job token lookup, so the job is not hardened",
		Remedy:    "no client action; none: retry once GitLab answers",
	},
	{
		Code: "runner-use-case", Actor: ActorOperator, Binding: "use-case", Evaluated: true,
		FirstLine: "the job asks for a privileged, docker-in-docker, runtime-socket or remote Docker use case, which a hardened node never runs",
		Remedy:    "no client action; operator: run the job on a node class that allows it, which signs no L3 provenance",
	},
	{
		Code: "runner-fork", Actor: ActorOperator, Binding: bindingJob, Evaluated: true,
		FirstLine: "the job runs code from a fork, which is never hardened",
		Remedy:    "no client action; operator: fork pipelines run unhardened",
	},
	{
		Code: "runner-isolation", Actor: ActorOperator, Binding: "isolation", Evaluated: true,
		FirstLine: "a running container of the job contradicts its approved configuration",
		Remedy:    "no client action; operator: the node is tainted; re-image it and ask for a new grant",
	},
	{
		Code: "runner-container-bound", Actor: ActorOperator, Binding: bindingContainer, Evaluated: true,
		FirstLine: "the container is bound to another live job, or a stage names one not bound to this job",
		Remedy:    "no client action; operator: bind every container through container_create and container_bound before naming it",
	},
	{
		Code: "runner-stage-state", Actor: ActorOperator, Binding: "stage", Evaluated: true,
		FirstLine: "the stage message is out of order: no open stage_begin for it, or one already open",
		Remedy:    "no client action; operator: the runner must send stage_begin and stage_end once per stage, in order",
	},
	{
		Code: "runner-grant", Actor: ActorHuman, Binding: "grant", Evaluated: true,
		FirstLine: "this node holds no builder grant for this runner or runner group",
		Remedy:    "no client action; human: a tenant admin grants the node the builder role (cilockd-slsa-build-l3.md section 4.5)",
	},
	{
		Code: "runner-pool", Actor: ActorOperator, Binding: "pool", Evaluated: true,
		FirstLine: "no pooled container is live under this handle or with this id",
		Remedy:    "no client action; operator: open a pool with gh_pool_begin and bind its container before a job takes it",
	},
	{
		Code: "runner-create", Actor: ActorOperator, Binding: bindingContainer, Evaluated: true,
		FirstLine: "the container create breaks a create rule of the node",
		Remedy:    "no client action; operator: change the runner configuration so the create meets the node's rules",
	},
	{
		Code: "runner-bound", Actor: ActorOperator, Binding: bindingContainer, Evaluated: true,
		FirstLine: "the create token was not issued for this job",
		Remedy:    "no client action; operator: bind each container with the token its own container_create returned",
	},
	{
		Code: "runner-subject", Actor: ActorOperator, Binding: "subject", Evaluated: true,
		FirstLine: "a subject names a descriptor that was not sent, or one that is not a regular file",
		Remedy:    "no client action; operator: send each subject file as a descriptor in the same sendmsg as the line",
	},
	{
		Code: "runner-resource", Actor: ActorOperator, Binding: "resource", Evaluated: true,
		FirstLine: "the volume or network was announced in an earlier job, or not by this job",
		Remedy:    "no client action; operator: announce every per-job volume and network with resource_create under a fresh name",
	},
	{
		Code: "runner-cache", Actor: ActorOperator, Binding: "cache", Evaluated: true,
		FirstLine: "the signed cache could not be verified, so it is not restored and the job runs cold",
		Remedy:    "no client action; operator: the job runs without the cache",
	},
	{
		Code: "runner-config", Actor: ActorOperator, Binding: "config", Evaluated: true,
		FirstLine: "the runner configuration could not be judged",
		Remedy:    "no client action; operator: report every [[runners]] the unit serves in runner_hello",
	},
	{
		Code: "runner-token", Actor: ActorOperator, Binding: bindingContainer, Evaluated: true,
		FirstLine: "the create token was used before",
		Remedy:    "no client action; operator: each container_create token binds exactly one container",
	},
}

// All returns every entry, sorted by code.
func All() []Entry {
	out := append([]Entry(nil), entries...)
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}

// Lookup returns the entry for code.
func Lookup(code string) (Entry, bool) {
	for _, e := range entries {
		if e.Code == code {
			return e, true
		}
	}
	return Entry{}, false
}

type remediation struct {
	Command *string `json:"command"`
	Actor   string  `json:"actor"`
}

// object is the cilockd.md §4.5 envelope, carrying only the members the
// catalog knows. Commit, repository, principal and policy are the emitter's to
// add; the catalog never invents them.
type object struct {
	Code                string            `json:"code"`
	Decision            string            `json:"decision"`
	Evaluated           bool              `json:"evaluated"`
	FailedBinding       string            `json:"failed_binding"`
	MissingEvidence     []any             `json:"missing_evidence"`
	RetryWithoutChanges bool              `json:"retry_without_changes"`
	RetryAfter          *string           `json:"retry_after"`
	Remediation         remediation       `json:"remediation"`
	Detail              map[string]string `json:"detail,omitempty"`
	Why                 string            `json:"why"`
	Protocol            int               `json:"protocol"`
}

// Render returns the two lines a human and a parser read for code: the plain
// first line, then the cilockd-refusal: line. An uncatalogued code is an
// error, never a refusal with an invented actor. A retryable code's
// retry_after is the catalog's wait from now.
func Render(code string, detail map[string]string) (string, error) {
	e, ok := Lookup(code)
	if !ok {
		return "", fmt.Errorf("cilockd catalog: %q is not a catalogued refusal code", code)
	}
	return render(e, detail, e.RetryAfter)
}

// RenderRetryAfter is Render with the wait the emitter named in place of the
// catalog's. Only a retryable code takes one, and only a positive one: a
// retry_after anywhere else breaks the field rules a parser follows.
func RenderRetryAfter(code string, detail map[string]string, wait time.Duration) (string, error) {
	e, ok := Lookup(code)
	if !ok {
		return "", fmt.Errorf("cilockd catalog: %q is not a catalogued refusal code", code)
	}
	if !e.RetryWithoutChanges {
		return "", fmt.Errorf("cilockd catalog: %s is not retryable, so it carries no retry_after", code)
	}
	if wait <= 0 {
		return "", fmt.Errorf("cilockd catalog: %s: wait %v is not positive", code, wait)
	}
	return render(e, detail, wait)
}

// retryAt is the RFC 3339 instant wait from now, rounded up to the second so a
// client that waits until it never retries early. Zero is no instant.
func retryAt(wait time.Duration) *string {
	if wait <= 0 {
		return nil
	}
	at := time.Now().Add(wait).UTC()
	if t := at.Truncate(time.Second); !t.Equal(at) {
		at = t.Add(time.Second)
	}
	s := at.Format(time.RFC3339)
	return &s
}

func render(e Entry, detail map[string]string, wait time.Duration) (string, error) {
	b, err := json.Marshal(object{
		Code:                e.Code,
		Decision:            "REFUSED",
		Evaluated:           e.Evaluated,
		FailedBinding:       e.Binding,
		MissingEvidence:     []any{},
		RetryWithoutChanges: e.RetryWithoutChanges,
		RetryAfter:          retryAt(wait),
		Remediation:         remediation{Actor: e.Actor},
		Detail:              detail,
		Why:                 e.FirstLine + ". " + e.Remedy,
		Protocol:            protocolVersion,
	})
	if err != nil {
		return "", err
	}
	return e.FirstLine + "\n" + LinePrefix + string(b), nil
}

// ParseLine returns the object on a cilockd-refusal: line, and false for any
// other line.
func ParseLine(line string) (map[string]any, bool) {
	rest, ok := strings.CutPrefix(line, LinePrefix)
	if !ok {
		return nil, false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(rest), &m); err != nil {
		return nil, false
	}
	return m, true
}
