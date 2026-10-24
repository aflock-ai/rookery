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
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strings"
)

// The runner protocol, version 2 (docs/design/planned/cilockd-slsa-build-l3.md
// §5). A CI runner's main process reports each job to cilockd on
// RunnerSocketPath. One request per connection, one JSON line each way. The
// kernel and the platform's builder grant decide who may speak; no member of
// a request carries authority, and a CI job never speaks at all.
const (
	RunnerSocketPath      = "/run/cilockd/runner.sock"
	RunnerProtocolVersion = 2
	// RunnerLineCap is the longest request line (§5.4).
	RunnerLineCap = 1 << 20
	// RunnerMaxDescriptors is the most SCM_RIGHTS descriptors one request
	// carries (§5.5, job_end).
	RunnerMaxDescriptors = 64

	MsgRunnerHello     = "runner_hello"
	MsgJobBegin        = "job_begin"
	MsgResourceCreate  = "resource_create"
	MsgContainerCreate = "container_create"
	MsgContainerBound  = "container_bound"
	MsgStageBegin      = "stage_begin"
	MsgStageEnd        = "stage_end"
	MsgJobEnd          = "job_end"
	MsgCacheRestore    = "cache_restore"

	// GitHub Mode A (§5.8): a host registrar, no runner fork.
	MsgGHPoolBegin   = "gh_pool_begin"
	MsgGHPoolRelease = "gh_pool_release"
	MsgGHJobBegin    = "gh_job_begin"
	MsgGHJobEnd      = "gh_job_end"

	// MsgRefusal is the answer to any refused request; every other answer is
	// RunnerResultType of its request.
	MsgRefusal = "refusal"

	ModeEnforce = "enforce"
	ModeObserve = "observe"
)

// Refusal codes the runner socket answers with (§5.4). The server phase (P4)
// joins them to cilock's internal/cilockd/catalog, as SignerRefusalCodes are.
const (
	RefuseRunnerPeer              = "runner-peer"
	RefuseRunnerRequest           = "runner-request"
	RefuseRunnerJobLive           = "runner-job-live"
	RefuseRunnerJobUnknown        = "runner-job-unknown"
	RefuseRunnerJobUnverified     = "runner-job-unverified"
	RefuseRunnerGitLabUnavailable = "runner-gitlab-unavailable"
	RefuseRunnerUseCase           = "runner-use-case"
	RefuseRunnerFork              = "runner-fork"
	RefuseRunnerIsolation         = "runner-isolation"
	RefuseRunnerContainerBound    = "runner-container-bound"
	RefuseRunnerStageState        = "runner-stage-state"
	RefuseRunnerGrant             = "runner-grant"
	RefuseRunnerPool              = "runner-pool"
	RefuseRunnerCreate            = "runner-create"
	RefuseRunnerBound             = "runner-bound"
	RefuseRunnerSubject           = "runner-subject"
	RefuseRunnerResource          = "runner-resource"
	RefuseRunnerCache             = "runner-cache"
	// RefuseRunnerConfig: a runner_hello whose configuration cannot be judged.
	// A configuration that is judged and fails a node rule is hardened:false.
	RefuseRunnerConfig = "runner-config"
	// RefuseRunnerToken: a create_token presented twice.
	RefuseRunnerToken = "runner-token"
)

// RunnerRefusalCodes is every runner Refuse* code, the list the catalogue joins.
var RunnerRefusalCodes = []string{
	RefuseRunnerPeer, RefuseRunnerRequest, RefuseRunnerJobLive, RefuseRunnerJobUnknown,
	RefuseRunnerJobUnverified, RefuseRunnerGitLabUnavailable, RefuseRunnerUseCase, RefuseRunnerFork,
	RefuseRunnerIsolation, RefuseRunnerContainerBound, RefuseRunnerStageState, RefuseRunnerGrant,
	RefuseRunnerPool, RefuseRunnerCreate, RefuseRunnerBound, RefuseRunnerSubject, RefuseRunnerResource,
	RefuseRunnerCache, RefuseRunnerConfig, RefuseRunnerToken,
}

var (
	runnerHex64       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	runnerHex32       = regexp.MustCompile(`^[0-9a-f]{32}$`)
	runnerCommit      = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	runnerImageDigest = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
)

// RunnerHello is sent at runner start and on config reload (§5.5). Config
// covers every [[runners]] the unit serves; cilockd hashes its canonical form
// and compares it to the builder grant's runner_config_sha256.
type RunnerHello struct {
	V      int          `json:"v"`
	Type   string       `json:"type"`
	Mode   string       `json:"mode"`
	Runner RunnerBinary `json:"runner"`
	Config RunnerConfig `json:"config"`
}

type RunnerBinary struct {
	Version      string `json:"version"`
	BinarySHA256 string `json:"binary_sha256"`
	HelperImage  string `json:"helper_image"`
}

type RunnerConfig struct {
	SessionServer    bool          `json:"session_server"`
	ShutdownTimeoutS int           `json:"shutdown_timeout_s"`
	Runners          []RunnerEntry `json:"runners"`
}

type RunnerEntry struct {
	ID             string          `json:"id"`
	Executor       string          `json:"executor"`
	Docker         *DockerConfig   `json:"docker,omitempty"`
	FeatureFlags   map[string]bool `json:"feature_flags"`
	Infrastructure *Infrastructure `json:"infrastructure,omitempty"`
}

// DockerConfig is the [runners.docker] section, every key the node rules read
// (§6.3). A key the runner omits decodes to its zero value, which the node
// rules judge like any other value; it is never read as "not configured".
type DockerConfig struct {
	Privileged                bool     `json:"privileged"`
	AllowedPrivilegedImages   []string `json:"allowed_privileged_images"`
	AllowedPrivilegedServices []string `json:"allowed_privileged_services"`
	ServicesPrivileged        bool     `json:"services_privileged"`
	CapAdd                    []string `json:"cap_add"`
	CapDrop                   []string `json:"cap_drop"`
	Devices                   []string `json:"devices"`
	DeviceCgroupRules         []string `json:"device_cgroup_rules"`
	NetworkMode               string   `json:"network_mode"`
	Volumes                   []string `json:"volumes"`
	VolumesFrom               []string `json:"volumes_from"`
	CacheDir                  string   `json:"cache_dir"`
	DisableCache              bool     `json:"disable_cache"`
	SecurityOpt               []string `json:"security_opt"`
	Runtime                   string   `json:"runtime"`
	UsernsMode                string   `json:"userns_mode"`
	Host                      string   `json:"host"`
}

// Infrastructure is the host infrastructure a runner declares (§6.6), in
// the shape the GitLab fork sends and slsa3 accepted
// (docs/design/planned/cilockd-runner-protocol-p3-p4.md D1). Every list is
// present; Cache and Artifactory are null when not configured. It is
// configuration, so the grant's runner_config_sha256 covers it.
type Infrastructure struct {
	EgressAllow []string           `json:"egress_allow"`
	Cache       *CacheReport       `json:"cache"`
	GitMirrors  []GitMirror        `json:"git_mirrors"`
	Artifactory *ArtifactoryReport `json:"artifactory"`
}

// CacheReport is the signed-cache store and the caches a runner may restore.
type CacheReport struct {
	Store  string        `json:"store"`
	Tenant string        `json:"tenant"`
	Caches []CacheConfig `json:"caches"`
}

// CacheConfig is one [[runners.cilock.caches]] entry. The class is the
// administrator's, never the job's.
type CacheConfig struct {
	Name             string   `json:"name"`
	Class            string   `json:"class"`
	Ecosystem        string   `json:"ecosystem"`
	Toolchain        string   `json:"toolchain"`
	RuntimeToolchain bool     `json:"runtime_toolchain"`
	ToolchainDigest  string   `json:"toolchain_digest"`
	Lockfiles        []string `json:"lockfiles"`
	MaxBytes         int64    `json:"max_bytes"`
}

// GitMirror is a read-only reference mirror the host keeps for a project.
type GitMirror struct {
	Project string `json:"project"`
	Path    string `json:"path"`
}

// ArtifactoryReport names the job-token group and the virtual repositories
// it may read. The admin token the runner mints with is never reported.
type ArtifactoryReport struct {
	URL          string   `json:"url"`
	Group        string   `json:"group"`
	Repositories []string `json:"repositories"`
	Variable     string   `json:"variable"`
}

// JobBegin is sent after the runner accepts a job, before any container is
// created (§5.5). JobToken is used once by cilockd and never stored (§6.5);
// Artifactory carries a token id, never a token.
type JobBegin struct {
	V           int             `json:"v"`
	Type        string          `json:"type"`
	Mode        string          `json:"mode"`
	CI          string          `json:"ci"`
	RunnerID    string          `json:"runner_id"`
	Job         JobFacts        `json:"job"`
	JobToken    string          `json:"job_token"`
	Executor    string          `json:"executor"`
	UseCase     UseCase         `json:"use_case"`
	Execution   Execution       `json:"execution"`
	Definition  json.RawMessage `json:"definition"`
	Variables   []Variable      `json:"variables"`
	Artifactory *ArtifactoryRef `json:"artifactory,omitempty"`
}

type JobFacts struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Stage          string `json:"stage"`
	ProjectID      string `json:"project_id"`
	ProjectPath    string `json:"project_path"`
	PipelineID     string `json:"pipeline_id"`
	PipelineSource string `json:"pipeline_source"`
	Ref            string `json:"ref"`
	RefType        string `json:"ref_type"`
	Tag            bool   `json:"tag"`
	Protected      bool   `json:"protected"`
	Fork           bool   `json:"fork"`
	SHA            string `json:"sha"`
	ConfigPath     string `json:"config_path"`
	TimeoutS       int    `json:"timeout_s"`
}

type UseCase struct {
	Privileged   bool   `json:"privileged"`
	DinD         bool   `json:"dind"`
	DockerSocket bool   `json:"docker_socket"`
	DockerHost   string `json:"docker_host"`
	User         string `json:"user"`
}

type Execution struct {
	Path         string          `json:"path"`
	FeatureFlags map[string]bool `json:"feature_flags"`
	GitStrategy  string          `json:"git_strategy"`
	CacheRestore bool            `json:"cache_restore"`
}

// Variable names a job variable. Values are never sent (§7).
type Variable struct {
	Name   string `json:"name"`
	Masked bool   `json:"masked,omitempty"`
}

type ArtifactoryRef struct {
	TokenID  string `json:"token_id"`
	ExpiresS int    `json:"expires_s"`
}

// ResourceCreate announces a Docker volume or network before it is created.
type ResourceCreate struct {
	V         int    `json:"v"`
	Type      string `json:"type"`
	Mode      string `json:"mode"`
	JobHandle string `json:"job_handle"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
}

// ContainerCreate is the gate before every ContainerCreate (§5.5, §6.3).
type ContainerCreate struct {
	V          int        `json:"v"`
	Type       string     `json:"type"`
	Mode       string     `json:"mode"`
	JobHandle  string     `json:"job_handle,omitempty"`
	PoolHandle string     `json:"pool_handle,omitempty"`
	Role       string     `json:"role"`
	Image      string     `json:"image"`
	Entrypoint []string   `json:"entrypoint"`
	Cmd        []string   `json:"cmd"`
	HostConfig HostConfig `json:"host_config"`
}

type HostConfig struct {
	Privileged        bool          `json:"privileged"`
	CapAdd            []string      `json:"cap_add"`
	CapDrop           []string      `json:"cap_drop"`
	Devices           []string      `json:"devices"`
	DeviceCgroupRules []string      `json:"device_cgroup_rules"`
	SecurityOpt       []string      `json:"security_opt"`
	NetworkMode       string        `json:"network_mode"`
	IpcMode           string        `json:"ipc_mode"`
	PidMode           string        `json:"pid_mode"`
	UsernsMode        string        `json:"userns_mode"`
	Runtime           string        `json:"runtime"`
	Binds             []string      `json:"binds"`
	Volumes           []VolumeMount `json:"volumes"`
	VolumesFrom       []string      `json:"volumes_from"`
}

type VolumeMount struct {
	Name     string `json:"name"`
	Target   string `json:"target"`
	Reusable bool   `json:"reusable"`
}

type ContainerBound struct {
	V           int    `json:"v"`
	Type        string `json:"type"`
	Mode        string `json:"mode"`
	JobHandle   string `json:"job_handle,omitempty"`
	PoolHandle  string `json:"pool_handle,omitempty"`
	CreateToken string `json:"create_token"`
	ContainerID string `json:"container_id"`
}

// StageBegin carries exactly one of ScriptSHA256 or the pair StepsSHA256 and
// Steps.
type StageBegin struct {
	V            int    `json:"v"`
	Type         string `json:"type"`
	Mode         string `json:"mode"`
	JobHandle    string `json:"job_handle"`
	Stage        string `json:"stage"`
	ScriptSHA256 string `json:"script_sha256,omitempty"`
	StepsSHA256  string `json:"steps_sha256,omitempty"`
	Steps        []Step `json:"steps,omitempty"`
	// Containers is every container of the job running now, each bound. It
	// is empty for an executor with no containers (shell, Kubernetes); the
	// job is then not hardened, but its stage is still gated and recorded.
	Containers []string `json:"containers"`
}

type Step struct {
	Name string `json:"name"`
	Ref  string `json:"ref"`
}

type StageEnd struct {
	V         int    `json:"v"`
	Type      string `json:"type"`
	Mode      string `json:"mode"`
	JobHandle string `json:"job_handle"`
	Stage     string `json:"stage"`
	ExitCode  int    `json:"exit_code"`
}

type JobEnd struct {
	V         int          `json:"v"`
	Type      string       `json:"type"`
	Mode      string       `json:"mode"`
	JobHandle string       `json:"job_handle"`
	Status    string       `json:"status"`
	Stages    []string     `json:"stages"`
	Subjects  []JobSubject `json:"subjects"`
	Inputs    []JobInput   `json:"inputs"`
}

// JobSubject is a file passed by descriptor (FD, an index into the
// SCM_RIGHTS array) or a digest-only subject; exactly one.
type JobSubject struct {
	Name   string            `json:"name"`
	FD     *int              `json:"fd,omitempty"`
	Digest map[string]string `json:"digest,omitempty"`
	// Cache is set on a saved signed cache's subject, cache/<scope>/<key>.
	// Its inputs are the runner's claim, recorded in the provenance a later
	// cache_restore is held to.
	Cache *SubjectCache `json:"cache,omitempty"`
}

type SubjectCache struct {
	Name      string      `json:"name"`
	Class     string      `json:"class"`
	Ecosystem string      `json:"ecosystem"`
	Inputs    CacheInputs `json:"inputs"`
}

// CacheInputs are what a cache key is the digest of (§6.6 C): lockfile
// digests at the commit, the build image by digest, the toolchain pin's
// digest, and the commit for an output cache ("" for a dependency cache).
type CacheInputs struct {
	Lockfiles []Lockfile `json:"lockfiles"`
	Image     string     `json:"image"`
	Toolchain string     `json:"toolchain"`
	Commit    string     `json:"commit"`
}

type Lockfile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// CacheRestore hands cilockd a signed cache's archive as descriptor FD,
// before any container of the job starts (§6.6 C). The runner extracts it
// only on cache_restore_result ok, and then only Entries when set.
type CacheRestore struct {
	V                int         `json:"v"`
	Type             string      `json:"type"`
	Mode             string      `json:"mode"`
	JobHandle        string      `json:"job_handle"`
	Name             string      `json:"name"`
	Class            string      `json:"class"`
	Ecosystem        string      `json:"ecosystem"`
	Scope            string      `json:"scope"`
	Key              string      `json:"key"`
	Inputs           CacheInputs `json:"inputs"`
	ProvenanceGitoid string      `json:"provenance_gitoid"`
	FD               int         `json:"fd"`
}

type JobInput struct {
	Kind   string            `json:"kind"`
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

func checkHead(v int, mode string) error {
	if v != RunnerProtocolVersion {
		return fmt.Errorf("protocol version %d, want %d", v, RunnerProtocolVersion)
	}
	if mode != ModeEnforce && mode != ModeObserve {
		return fmt.Errorf("mode %q", mode)
	}
	return nil
}

func checkHandle(h string) error {
	if !runnerHex32.MatchString(h) {
		return errors.New("job_handle must be 32 lowercase hex")
	}
	return nil
}

// Check refuses a hello missing what the node rules read.
func (m RunnerHello) Check() error {
	if err := checkHead(m.V, m.Mode); err != nil {
		return err
	}
	// The helper image is judged, not parsed: one not pinned by digest (or a
	// shell runner's empty one) is a node rule that answers hardened false
	// (§5.7), never a refusal that leaves the runner with no answer at all.
	if m.Runner.Version == "" || !runnerHex64.MatchString(m.Runner.BinarySHA256) {
		return errors.New("runner needs version and binary_sha256")
	}
	if len(m.Config.Runners) == 0 {
		return errors.New("config names no runner")
	}
	for _, r := range m.Config.Runners {
		if r.ID == "" || r.Executor == "" {
			return errors.New("each runner needs id and executor")
		}
	}
	return nil
}

// Check refuses a job_begin that names no verifiable job.
func (m JobBegin) Check() error {
	if err := checkHead(m.V, m.Mode); err != nil {
		return err
	}
	j := m.Job
	switch {
	case m.CI != "gitlab":
		return fmt.Errorf("ci %q", m.CI)
	case m.RunnerID == "" || j.ID == "" || j.ProjectID == "" || j.PipelineID == "" || j.Ref == "":
		return errors.New("runner_id, job.id, job.project_id, job.pipeline_id and job.ref are required")
	case !runnerCommit.MatchString(j.SHA):
		return errors.New("job.sha must be 40 or 64 lowercase hex")
	case m.JobToken == "" || len(m.JobToken) > 4096:
		return errors.New("job_token must be present and at most 4 KiB")
	case len(bytes.TrimSpace(m.Definition)) == 0 || bytes.TrimSpace(m.Definition)[0] != '{':
		return errors.New("definition must be a JSON object")
	case m.Artifactory != nil && m.Artifactory.TokenID == "":
		return errors.New("artifactory needs token_id")
	}
	return nil
}

func (m ResourceCreate) Check() error {
	if err := checkHead(m.V, m.Mode); err != nil {
		return err
	}
	if m.Kind != "volume" && m.Kind != "network" {
		return fmt.Errorf("kind %q", m.Kind)
	}
	if m.Name == "" {
		return errors.New("name is required")
	}
	return checkHandle(m.JobHandle)
}

func (m ContainerCreate) Check() error {
	if err := checkHead(m.V, m.Mode); err != nil {
		return err
	}
	if m.Role == "" || !runnerImageDigest.MatchString(m.Image) {
		return errors.New("role and an image pinned by digest are required")
	}
	return checkJobOrPool(m.JobHandle, m.PoolHandle)
}

// checkJobOrPool requires exactly one of a job handle or, for a GitHub
// pooled container created before any job exists (§5.8), a pool handle.
func checkJobOrPool(job, pool string) error {
	switch {
	case (job == "") == (pool == ""):
		return errors.New("exactly one of job_handle or pool_handle")
	case pool != "":
		if !runnerHex32.MatchString(pool) {
			return errors.New("pool_handle must be 32 lowercase hex")
		}
		return nil
	}
	return checkHandle(job)
}

func (m ContainerBound) Check() error {
	if err := checkHead(m.V, m.Mode); err != nil {
		return err
	}
	if !runnerHex32.MatchString(m.CreateToken) || !runnerHex64.MatchString(m.ContainerID) {
		return errors.New("create_token (32 hex) and container_id (64 hex) are required")
	}
	return checkJobOrPool(m.JobHandle, m.PoolHandle)
}

func (m StageBegin) Check() error {
	if err := checkHead(m.V, m.Mode); err != nil {
		return err
	}
	script := m.ScriptSHA256 != ""
	steps := m.StepsSHA256 != "" || len(m.Steps) > 0
	switch {
	case script == steps:
		return errors.New("exactly one of script_sha256 or steps_sha256 with steps")
	case script && !runnerHex64.MatchString(m.ScriptSHA256):
		return errors.New("script_sha256 must be 64 lowercase hex")
	case steps && (!runnerHex64.MatchString(m.StepsSHA256) || len(m.Steps) == 0):
		return errors.New("steps need steps_sha256 (64 hex) and at least one step")
	case m.Stage == "":
		return errors.New("stage is required")
	}
	return checkHandle(m.JobHandle)
}

func (m StageEnd) Check() error {
	if err := checkHead(m.V, m.Mode); err != nil {
		return err
	}
	if m.Stage == "" {
		return errors.New("stage is required")
	}
	return checkHandle(m.JobHandle)
}

func (m JobEnd) Check() error {
	if err := checkHead(m.V, m.Mode); err != nil {
		return err
	}
	if m.Status != "success" && m.Status != "failed" && m.Status != "canceled" {
		return fmt.Errorf("status %q", m.Status)
	}
	for _, s := range m.Subjects {
		if err := checkJobSubject(s); err != nil {
			return err
		}
	}
	for _, in := range m.Inputs {
		if in.Name == "" || !runnerDigest(in.Digest) {
			return errors.New(`each input needs a name and a digest of {"sha256": 64 lowercase hex}`)
		}
	}
	return checkHandle(m.JobHandle)
}

// checkJobSubject refuses a job_end subject that is not exactly one of an fd
// inside the descriptors sent or a well-formed digest, or whose cache
// description no key could be computed from.
func checkJobSubject(s JobSubject) error {
	if s.Name == "" || (s.FD == nil) == (len(s.Digest) == 0) {
		return errors.New("each subject needs a name and exactly one of fd or digest")
	}
	if s.FD == nil && !runnerDigest(s.Digest) {
		return errors.New(`a subject digest must be {"sha256": 64 lowercase hex}`)
	}
	if s.FD != nil && (*s.FD < 0 || *s.FD >= RunnerMaxDescriptors) {
		return fmt.Errorf("subject fd must index the at most %d descriptors sent", RunnerMaxDescriptors)
	}
	if s.Cache == nil {
		return nil
	}
	if s.FD == nil {
		return errors.New("a cache subject is an archive passed by fd")
	}
	return checkCache(s.Cache.Name, s.Cache.Class, s.Cache.Ecosystem, s.Cache.Inputs)
}

// runnerDigest admits a digest map of exactly one entry, sha256, as 64
// lowercase hex: the only digest the protocol names. A malformed digest would
// otherwise reach provenance as a checked subject (Codex on #14902).
func runnerDigest(d map[string]string) bool {
	return len(d) == 1 && runnerHex64.MatchString(d["sha256"])
}

// checkCache refuses a cache description no key could be computed from.
func checkCache(name, class, ecosystem string, in CacheInputs) error {
	switch {
	case name == "":
		return errors.New("cache name is required")
	case class != "dependency" && class != "output":
		return fmt.Errorf("cache class %q", class)
	case ecosystem != "" && ecosystem != "go" && ecosystem != "npm":
		return fmt.Errorf("cache ecosystem %q", ecosystem)
	case class == "dependency" && ecosystem == "":
		return errors.New("a dependency cache names its ecosystem")
	}
	return checkCacheInputs(in)
}

// checkCacheInputs refuses inputs a key could not be recomputed from.
func checkCacheInputs(in CacheInputs) error {
	switch {
	case !runnerImageDigest.MatchString(in.Image):
		return errors.New("cache inputs.image must be pinned by digest")
	case !runnerHex64.MatchString(in.Toolchain):
		return errors.New("cache inputs.toolchain must be 64 lowercase hex")
	case in.Commit != "" && !runnerCommit.MatchString(in.Commit):
		return errors.New("cache inputs.commit must be empty or 40 or 64 lowercase hex")
	}
	for _, l := range in.Lockfiles {
		if l.Path == "" || !runnerHex64.MatchString(l.SHA256) {
			return errors.New("each lockfile needs a path and a 64 hex sha256")
		}
	}
	return nil
}

func (m CacheRestore) Check() error {
	if err := checkHead(m.V, m.Mode); err != nil {
		return err
	}
	if err := checkCache(m.Name, m.Class, m.Ecosystem, m.Inputs); err != nil {
		return err
	}
	switch {
	case strings.Count(m.Scope, "/") != 2 || strings.Contains(m.Scope, "//") || strings.HasPrefix(m.Scope, "/") || strings.HasSuffix(m.Scope, "/"):
		return errors.New("scope must be tenant/project/ref")
	case !runnerHex64.MatchString(m.Key):
		return errors.New("key must be 64 lowercase hex")
	case !runnerHex64.MatchString(m.ProvenanceGitoid):
		return errors.New("provenance_gitoid must be 64 lowercase hex")
	case m.FD != 0:
		return errors.New("the archive is the request's only descriptor, fd 0")
	}
	return checkHandle(m.JobHandle)
}

type runnerChecker interface{ Check() error }

// checkMembers refuses a request in which any member of any object, at any
// depth, is absent or JSON null, unless its Go field is omitempty or a
// pointer (a pointer member may be null, never absent). Go decodes an absent
// or null member to its zero value, and the zero value of privileged,
// use_case or host_config is the most permissive answer, so absence is
// refused here rather than judged later (Codex on #14902, fork mock parity).
func checkMembers(raw json.RawMessage, t reflect.Type, at string) error {
	null := bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
	switch {
	case t == rawMessageType:
		return nil
	case t.Kind() == reflect.Pointer:
		if null {
			return nil
		}
		return checkMembers(raw, t.Elem(), at)
	case null:
		return fmt.Errorf("member %s may not be null", at)
	case t.Kind() == reflect.Struct:
		return checkStructMembers(raw, t, at)
	case t.Kind() == reflect.Slice:
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return fmt.Errorf("member %s: %w", at, err)
		}
		for i, it := range items {
			if err := checkMembers(it, t.Elem(), fmt.Sprintf("%s[%d]", at, i)); err != nil {
				return err
			}
		}
	case t.Kind() == reflect.Map:
		var items map[string]json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return fmt.Errorf("member %s: %w", at, err)
		}
		for k, it := range items {
			if err := checkMembers(it, t.Elem(), at+"."+k); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkStructMembers requires every member of a struct that is not
// omitempty, then checks each present member at its own type.
func checkStructMembers(raw json.RawMessage, t reflect.Type, at string) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return fmt.Errorf("member %s: %w", at, err)
	}
	for i := range t.NumField() {
		f := t.Field(i)
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		v, ok := obj[name]
		switch {
		case !ok && opts == "omitempty":
			continue
		case !ok:
			return fmt.Errorf("member %s.%s is required", at, name)
		}
		if err := checkMembers(v, f.Type, at+"."+name); err != nil {
			return err
		}
	}
	return nil
}

var rawMessageType = reflect.TypeFor[json.RawMessage]()

// runnerRequestTypes maps each request type to a fresh message to decode into.
var runnerRequestTypes = map[string]func() runnerChecker{
	MsgRunnerHello:     func() runnerChecker { return &RunnerHello{} },
	MsgJobBegin:        func() runnerChecker { return &JobBegin{} },
	MsgResourceCreate:  func() runnerChecker { return &ResourceCreate{} },
	MsgContainerCreate: func() runnerChecker { return &ContainerCreate{} },
	MsgContainerBound:  func() runnerChecker { return &ContainerBound{} },
	MsgStageBegin:      func() runnerChecker { return &StageBegin{} },
	MsgStageEnd:        func() runnerChecker { return &StageEnd{} },
	MsgJobEnd:          func() runnerChecker { return &JobEnd{} },
	MsgCacheRestore:    func() runnerChecker { return &CacheRestore{} },
	MsgGHPoolBegin:     func() runnerChecker { return &GHPoolBegin{} },
	MsgGHPoolRelease:   func() runnerChecker { return &GHPoolRelease{} },
	MsgGHJobBegin:      func() runnerChecker { return &GHJobBegin{} },
	MsgGHJobEnd:        func() runnerChecker { return &GHJobEnd{} },
}

// ReadRunnerRequest reads exactly one request line of at most RunnerLineCap
// bytes and returns the typed, checked message. A longer line is refused
// before decoding; a key named twice, an unknown member, an unknown type,
// a version other than RunnerProtocolVersion and trailing data are refused.
func ReadRunnerRequest(r io.Reader) (any, error) {
	raw, err := bufio.NewReader(io.LimitReader(r, RunnerLineCap+1)).ReadBytes('\n')
	if len(raw) > RunnerLineCap {
		return nil, fmt.Errorf("runner request is over %d bytes", RunnerLineCap)
	}
	if err != nil {
		return nil, fmt.Errorf("runner request: want one line: %w", err)
	}
	return ParseRunnerRequest(raw)
}

// ParseRunnerRequest checks one request line already read, as
// ReadRunnerRequest does after reading it. The runner socket server reads
// the line itself, in the recvmsg that carries its descriptors.
func ParseRunnerRequest(raw []byte) (any, error) {
	if len(raw) > RunnerLineCap {
		return nil, fmt.Errorf("runner request is over %d bytes", RunnerLineCap)
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return nil, fmt.Errorf("runner request: %w", err)
	}
	var head struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, fmt.Errorf("runner request: %w", err)
	}
	newMsg, ok := runnerRequestTypes[head.Type]
	if !ok {
		return nil, fmt.Errorf("runner request: type %q", head.Type)
	}
	msg := newMsg()
	if err := checkMembers(raw, reflect.TypeOf(msg).Elem(), "request"); err != nil {
		return nil, fmt.Errorf("runner request %s: %w", head.Type, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(msg); err != nil {
		return nil, fmt.Errorf("runner request: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("runner request: trailing data")
	}
	if err := msg.Check(); err != nil {
		return nil, fmt.Errorf("runner request %s: %w", head.Type, err)
	}
	return msg, nil
}

// RunnerResultType is the one success answer to a request of type t (§5.5).
func RunnerResultType(t string) string { return t + "_result" }

// The answers cilockd writes on the runner socket. Every answer carries
// "v":2 and only the members below (cilockd-runner-protocol-p3-p4.md D2,
// D3): the GitHub registrar decodes answers with unknown members refused.

// RunnerRefusal answers any refused request. Message is constant text plus
// values cilockd measured, never an echoed request field (§5.4).
type RunnerRefusal struct {
	V       int    `json:"v"`
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type RunnerHelloResult struct {
	V            int    `json:"v"`
	Type         string `json:"type"`
	NodeID       string `json:"node_id"`
	Pool         string `json:"pool"`
	ConfigSHA256 string `json:"config_sha256"`
	Hardened     bool   `json:"hardened"`
	Reason       string `json:"reason"`
}

type JobBeginResult struct {
	V         int    `json:"v"`
	Type      string `json:"type"`
	JobHandle string `json:"job_handle"`
	Hardened  bool   `json:"hardened"`
	Reason    string `json:"reason,omitempty"`
}

type ContainerCreateResult struct {
	V           int    `json:"v"`
	Type        string `json:"type"`
	OK          bool   `json:"ok"`
	CreateToken string `json:"create_token"`
}

// OKResult answers container_bound, resource_create, stage_begin and
// stage_end.
type OKResult struct {
	V    int    `json:"v"`
	Type string `json:"type"`
	OK   bool   `json:"ok"`
}

// CacheRestoreResult: when Entries is set, it is the only set of archive
// entries the runner may extract.
type CacheRestoreResult struct {
	V       int       `json:"v"`
	Type    string    `json:"type"`
	OK      bool      `json:"ok"`
	Entries *[]string `json:"entries,omitempty"`
}

// RunnerProvenance is a signed provenance envelope and its gitoid.
type RunnerProvenance struct {
	EnvelopeB64 string `json:"envelope_b64"`
	Gitoid      string `json:"gitoid"`
}

// JobEndResult carries the provenance, or null with a Reason.
type JobEndResult struct {
	V          int               `json:"v"`
	Type       string            `json:"type"`
	Provenance *RunnerProvenance `json:"provenance"`
	Reason     string            `json:"reason,omitempty"`
}

// GitHub Mode A messages (§5.8), in the shape the actions-runner-cilock
// registrar sends (registrar/internal/proto). Every fact the registrar
// reports is checked against the platform's own jobs lookup (P11); none is
// trusted.

// GHPoolBegin opens a handle for one pooled container before any job exists.
type GHPoolBegin struct {
	V             int    `json:"v"`
	Type          string `json:"type"`
	Mode          string `json:"mode"`
	CI            string `json:"ci"`
	RunnerGroupID int64  `json:"runner_group_id"`
}

// GHPoolRelease reports a pooled container removed without a job.
type GHPoolRelease struct {
	V           int    `json:"v"`
	Type        string `json:"type"`
	Mode        string `json:"mode"`
	PoolHandle  string `json:"pool_handle"`
	ContainerID string `json:"container_id"`
}

// GHJobBegin is sent after generate-jitconfig and before the runner in the
// container receives its configuration. RunnerID is the id GitHub returned
// for the just-in-time runner; the platform's lookup matches on it.
type GHJobBegin struct {
	V               int         `json:"v"`
	Type            string      `json:"type"`
	Mode            string      `json:"mode"`
	CI              string      `json:"ci"`
	Repository      string      `json:"repository"`
	RunnerGroupID   int64       `json:"runner_group_id"`
	RunnerName      string      `json:"runner_name"`
	RunnerID        int64       `json:"runner_id"`
	Host            GHHostFacts `json:"host"`
	PoolContainerID string      `json:"pool_container_id,omitempty"`
}

// GHHostFacts are the registrar's facts about how it runs the job, recorded
// as trusted-registrar fields.
type GHHostFacts struct {
	Pool                  string        `json:"pool"`
	NodeClass             string        `json:"node_class"`
	FreshContainer        bool          `json:"fresh_container"`
	SharedWritableVolumes []string      `json:"shared_writable_volumes"`
	CacheRestore          bool          `json:"cache_restore"`
	RunnerGroup           GHRunnerGroup `json:"runner_group"`
	Runtime               string        `json:"runtime"`
	Sysbox                bool          `json:"sysbox"`
	Network               string        `json:"network"`
	Egress                GHEgress      `json:"egress"`
	Image                 string        `json:"image"`
}

// GHRunnerGroup is the group's admission rule as GitHub reported it.
type GHRunnerGroup struct {
	ID                       int64    `json:"id"`
	Visibility               string   `json:"visibility"`
	AllowsPublicRepositories bool     `json:"allows_public_repositories"`
	RestrictedToWorkflows    bool     `json:"restricted_to_workflows"`
	SelectedWorkflows        []string `json:"selected_workflows"`
	Repositories             []string `json:"repositories"`
}

// GHEgress is the job's only way out: a per-job proxy admitting Allow.
type GHEgress struct {
	Mode         string   `json:"mode"`
	Allow        []string `json:"allow"`
	ProxyImage   string   `json:"proxy_image"`
	AllowPrivate bool     `json:"allow_private"`
}

// GHJobEnd is sent after the container exits. Job is what the registrar was
// told about the job and may be null; RunIDHint is where to look first.
type GHJobEnd struct {
	V         int         `json:"v"`
	Type      string      `json:"type"`
	Mode      string      `json:"mode"`
	JobHandle string      `json:"job_handle"`
	ExitCode  int         `json:"exit_code"`
	Subjects  []GHSubject `json:"subjects"`
	Job       *GHJobFacts `json:"job"`
	RunIDHint int64       `json:"run_id_hint,omitempty"`
}

// GHSubject is a file from /cilock/out passed by descriptor.
type GHSubject struct {
	Name string `json:"name"`
	FD   int    `json:"fd"`
}

// GHJobFacts is the registrar's report of the job; any field that differs
// from the platform's lookup refuses provenance.
type GHJobFacts struct {
	RunID        int64  `json:"run_id"`
	RunAttempt   int64  `json:"run_attempt"`
	JobID        int64  `json:"job_id"`
	JobName      string `json:"job_name"`
	WorkflowPath string `json:"workflow_path"`
	Event        string `json:"event"`
	HeadSHA      string `json:"head_sha"`
	HeadBranch   string `json:"head_branch"`
	Status       string `json:"status"`
	Conclusion   string `json:"conclusion"`
}

var runnerRepository = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

func (m GHPoolBegin) Check() error {
	if err := checkHead(m.V, m.Mode); err != nil {
		return err
	}
	if m.CI != "github" || m.RunnerGroupID <= 0 {
		return errors.New("ci github and a runner_group_id are required")
	}
	return nil
}

func (m GHPoolRelease) Check() error {
	if err := checkHead(m.V, m.Mode); err != nil {
		return err
	}
	if !runnerHex32.MatchString(m.PoolHandle) || !runnerHex64.MatchString(m.ContainerID) {
		return errors.New("pool_handle (32 hex) and container_id (64 hex) are required")
	}
	return nil
}

func (m GHJobBegin) Check() error {
	if err := checkHead(m.V, m.Mode); err != nil {
		return err
	}
	switch {
	case m.CI != "github":
		return fmt.Errorf("ci %q", m.CI)
	case !runnerRepository.MatchString(m.Repository):
		return errors.New("repository must be owner/repo")
	case m.RunnerGroupID <= 0 || m.RunnerID <= 0 || m.RunnerName == "":
		return errors.New("runner_group_id, runner_id and runner_name are required")
	case m.PoolContainerID != "" && !runnerHex64.MatchString(m.PoolContainerID):
		return errors.New("pool_container_id must be 64 lowercase hex")
	}
	return nil
}

func (m GHJobEnd) Check() error {
	if err := checkHead(m.V, m.Mode); err != nil {
		return err
	}
	if len(m.Subjects) > RunnerMaxDescriptors {
		return fmt.Errorf("at most %d subjects", RunnerMaxDescriptors)
	}
	for _, s := range m.Subjects {
		if s.Name == "" || s.FD < 0 || s.FD >= RunnerMaxDescriptors {
			return errors.New("each subject needs a name and an fd indexing the descriptors sent")
		}
	}
	if m.RunIDHint < 0 {
		return errors.New("run_id_hint must not be negative")
	}
	return checkHandle(m.JobHandle)
}

// GHPoolBeginResult answers gh_pool_begin.
type GHPoolBeginResult struct {
	V          int    `json:"v"`
	Type       string `json:"type"`
	PoolHandle string `json:"pool_handle"`
}

// GHJobBeginResult answers gh_job_begin. The registrar refuses an answer
// with any other member, so it has no reason (design note D3).
type GHJobBeginResult struct {
	V         int    `json:"v"`
	Type      string `json:"type"`
	JobHandle string `json:"job_handle"`
	Hardened  bool   `json:"hardened"`
}
