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
	"regexp"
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

	MsgRunnerHello     = "runner_hello"
	MsgJobBegin        = "job_begin"
	MsgResourceCreate  = "resource_create"
	MsgContainerCreate = "container_create"
	MsgContainerBound  = "container_bound"
	MsgStageBegin      = "stage_begin"
	MsgStageEnd        = "stage_end"
	MsgJobEnd          = "job_end"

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
)

// RunnerRefusalCodes is every runner Refuse* code, the list the catalogue joins.
var RunnerRefusalCodes = []string{
	RefuseRunnerPeer, RefuseRunnerRequest, RefuseRunnerJobLive, RefuseRunnerJobUnknown,
	RefuseRunnerJobUnverified, RefuseRunnerGitLabUnavailable, RefuseRunnerUseCase, RefuseRunnerFork,
	RefuseRunnerIsolation, RefuseRunnerContainerBound, RefuseRunnerStageState, RefuseRunnerGrant,
	RefuseRunnerPool, RefuseRunnerCreate, RefuseRunnerBound, RefuseRunnerSubject, RefuseRunnerResource,
	RefuseRunnerCache,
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

// Infrastructure is the host infrastructure a runner declares (§6.6); images
// are named by digest only.
type Infrastructure struct {
	EgressAllowlist  []string `json:"egress_allowlist"`
	CacheStore       string   `json:"cache_store"`
	CacheClasses     []string `json:"cache_classes"`
	GitMirrors       []string `json:"git_mirrors"`
	ArtifactoryGroup string   `json:"artifactory_group"`
	ImageDigests     []string `json:"image_digests"`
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
	JobHandle  string     `json:"job_handle"`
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
	JobHandle   string `json:"job_handle"`
	CreateToken string `json:"create_token"`
	ContainerID string `json:"container_id"`
}

// StageBegin carries exactly one of ScriptSHA256 or the pair StepsSHA256 and
// Steps.
type StageBegin struct {
	V            int      `json:"v"`
	Type         string   `json:"type"`
	Mode         string   `json:"mode"`
	JobHandle    string   `json:"job_handle"`
	Stage        string   `json:"stage"`
	ScriptSHA256 string   `json:"script_sha256,omitempty"`
	StepsSHA256  string   `json:"steps_sha256,omitempty"`
	Steps        []Step   `json:"steps,omitempty"`
	Containers   []string `json:"containers"`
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
	if m.Runner.Version == "" || !runnerHex64.MatchString(m.Runner.BinarySHA256) || !runnerImageDigest.MatchString(m.Runner.HelperImage) {
		return errors.New("runner needs version, binary_sha256 and helper_image pinned by digest")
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
	return checkHandle(m.JobHandle)
}

func (m ContainerBound) Check() error {
	if err := checkHead(m.V, m.Mode); err != nil {
		return err
	}
	if !runnerHex32.MatchString(m.CreateToken) || !runnerHex64.MatchString(m.ContainerID) {
		return errors.New("create_token (32 hex) and container_id (64 hex) are required")
	}
	return checkHandle(m.JobHandle)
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
	case m.Stage == "" || len(m.Containers) == 0:
		return errors.New("stage and containers are required")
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
		if s.Name == "" || (s.FD == nil) == (len(s.Digest) == 0) {
			return errors.New("each subject needs a name and exactly one of fd or digest")
		}
	}
	return checkHandle(m.JobHandle)
}

type runnerChecker interface{ Check() error }

// runnerRequiredMembers names, per request type, the top-level members that
// must be present and not null. Go decodes an absent or null member to its
// zero value, and the zero value of an object such as use_case or
// host_config reads as the most permissive answer, so absence is refused here
// rather than judged later.
// memberJobHandle is the member every per-job request names.
const memberJobHandle = "job_handle"

// requiredWithHead is the members every request carries, then extra.
func requiredWithHead(extra ...string) []string {
	return append([]string{"v", "type", "mode"}, extra...)
}

var runnerRequiredMembers = map[string][]string{
	MsgRunnerHello:     requiredWithHead("runner", "config"),
	MsgJobBegin:        requiredWithHead("ci", "runner_id", "job", "job_token", "executor", "use_case", "execution", "definition", "variables"),
	MsgResourceCreate:  requiredWithHead(memberJobHandle, "kind", "name"),
	MsgContainerCreate: requiredWithHead(memberJobHandle, "role", "image", "entrypoint", "cmd", "host_config"),
	MsgContainerBound:  requiredWithHead(memberJobHandle, "create_token", "container_id"),
	MsgStageBegin:      requiredWithHead(memberJobHandle, "stage", "containers"),
	MsgStageEnd:        requiredWithHead(memberJobHandle, "stage", "exit_code"),
	MsgJobEnd:          requiredWithHead(memberJobHandle, "status", "stages", "subjects", "inputs"),
}

// checkRequiredMembers refuses a request missing a required member or
// carrying one as JSON null.
func checkRequiredMembers(raw []byte, typ string) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return err
	}
	for _, k := range runnerRequiredMembers[typ] {
		v, ok := top[k]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return fmt.Errorf("member %q is required and may not be null", k)
		}
	}
	return nil
}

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
	if err := checkRequiredMembers(raw, head.Type); err != nil {
		return nil, fmt.Errorf("runner request %s: %w", head.Type, err)
	}
	msg := newMsg()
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
