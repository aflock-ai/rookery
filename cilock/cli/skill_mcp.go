// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aflock-ai/rookery/cilock/agentplugin"
)

// Registration is read and changed through each agent's CLI. Check the
// effective command and the requested scope before writing the skill.

func runAgentCLI(ctx context.Context, dir, configDir, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // agent and subcommand are selected by planSkillMCP
	cmd.Dir = dir
	if configDir != "" {
		cmd.Env = append(cmd.Environ(), "CLAUDE_CONFIG_DIR="+configDir)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	return out.Bytes(), errOut.Bytes(), err
}

// mcpAction is what registering did, or would do.
type mcpAction string

const (
	mcpRegistered mcpAction = "registered"
	mcpUnchanged  mcpAction = "already registered"
	mcpSkipped    mcpAction = "not registered"
)

// mcpPlan is the registration for one agent and scope, decided before the
// skill is written. apply is nil unless something is to be run.
type mcpPlan struct {
	Action mcpAction
	Note   string
	apply  func(context.Context) error
}

// mcpConflictError refuses an install because the agent already has a
// cilockd that is not `cilock mcp`.
type mcpConflictError struct {
	Agent  agentplugin.Agent
	Remove string
}

func (e *mcpConflictError) Error() string {
	if e.Remove == "" {
		return "The effective Codex registration for cilockd conflicts with this installation. Check the project's Codex configuration and its inherited settings for cilockd. Pass --no-mcp to install only the skill."
	}
	return fmt.Sprintf("%s already has an MCP server named %s that is not `cilock mcp`; its effective registration conflicts with this installation. Keep it and pass --no-mcp to install only the skill, or remove it (`%s`) and install again",
		e.Agent.DisplayName(), mcpServerName, e.Remove)
}

// ourArgv is the server's command line, as `cilock mcp config` prints it.
var ourArgv = []string{binaryName, mcpArg}

// mcpGetArg is the agent CLIs' word for reading one registration.
const mcpGetArg = "get"

// Each CLI reports an absent registration with a specific diagnostic. Any
// other failed lookup leaves the requested scope unknown.
func missingRegistration(agent agentplugin.Agent, stdout, stderr []byte) bool {
	var want string
	switch agent {
	case agentplugin.AgentClaude:
		want = "No MCP server named \"cilockd\". Run `claude mcp add` to add one."
	case agentplugin.AgentCodex:
		want = "Error: No MCP server named 'cilockd' found."
	default:
		return false
	}
	out, diagnostic := strings.TrimSpace(string(stdout)), strings.TrimSpace(string(stderr))
	return (out == want && diagnostic == "") || (out == "" && diagnostic == want)
}

// planSkillMCP decides the registration for t. An error refuses the install.
func planSkillMCP(ctx context.Context, t agentplugin.Target) (mcpPlan, error) {
	if t.Explicit || t.Agent == agentplugin.AgentCustom {
		return mcpPlan{Action: mcpSkipped, Note: "no agent named (--dir); `cilock mcp config <client>` prints the line to register it"}, nil
	}
	switch t.Agent {
	case agentplugin.AgentClaude:
		argv := append(mcpAdd(clientClaude, "--scope", string(t.Scope)), mcpServerName, "--")
		return planWithCLI(ctx, t, append(argv, ourArgv...), []string{clientClaude, mcpArg, mcpGetArg, mcpServerName}, claudeVerdict)
	case agentplugin.AgentCodex:
		argv := append(append(mcpAdd(clientCodex), mcpServerName, "--"), ourArgv...)
		get := []string{clientCodex, mcpArg, mcpGetArg, mcpServerName, "--json"}
		if t.Scope == agentplugin.ScopeProject {
			return inspectCodexProject(ctx, t, get)
		}
		return planWithCLI(ctx, t, argv, get, codexVerdict)
	case agentplugin.AgentOpenCode:
		c, _ := mcpClientByID(clientOpenCode)
		return mcpPlan{Action: mcpSkipped, Note: "`opencode mcp add` asks for a local server's command interactively; put this in opencode.json (merge it with what is there):\n" + c.Render(ourArgv[1:])}, nil
	}
	return mcpPlan{}, fmt.Errorf("no MCP registration known for agent %q", t.Agent)
}

// Codex exposes only a user-wide add command. A project install may inspect
// an existing registration and has no mutation or native add fallback.
func inspectCodexProject(ctx context.Context, t agentplugin.Target, get []string) (mcpPlan, error) {
	skipped := mcpPlan{Action: mcpSkipped, Note: "The Codex CLI has no project-scoped add command. If you want cilockd in every project, choose user scope explicitly: cilock skill install --agent codex --scope user"}
	if _, err := exec.LookPath(clientCodex); err == nil {
		dir := filepath.Dir(filepath.Dir(t.SkillsDir))
		state, err := lookupRegistration(ctx, t, dir, "", get, codexVerdict)
		if err != nil {
			return mcpPlan{}, err
		}
		if state == requestedScope {
			return mcpPlan{Action: mcpUnchanged, Note: "the existing server is effective in this project"}, nil
		}
	}
	return skipped, nil
}

// verdict reads a CLI's answer for a registered cilockd at the requested
// scope: elsewhere when the entry it shows is at another scope (so this
// scope still needs one), else ours or the command that removes it. A non-nil
// error is an answer it cannot read.
type verdict func(out []byte, scope agentplugin.Scope) (elsewhere, ours bool, remove string, err error)

// planWithCLI asks the agent's CLI (get) whether cilockd is registered, and
// plans add when it is not. It runs in the repository root for a project
// install (every agent's project skills directory is <root>/<dir>/skills),
// otherwise in the working directory, so the CLI answers for sessions there.
func planWithCLI(ctx context.Context, t agentplugin.Target, add, get []string, read verdict) (mcpPlan, error) {
	if _, err := exec.LookPath(add[0]); err != nil {
		return mcpPlan{Action: mcpSkipped, Note: fmt.Sprintf("`%s` is not on PATH; register it with: %s", add[0], shellJoin(add...))}, nil //nolint:nilerr // a missing CLI is reported, not an error
	}
	dir := "" // exec uses the working directory for a user install.
	if t.Scope == agentplugin.ScopeProject {
		dir = filepath.Dir(filepath.Dir(t.SkillsDir))
	}
	state, err := installationRegistration(ctx, t, dir, get, read)
	if err != nil {
		return mcpPlan{}, err
	}
	if state == requestedScope {
		return mcpPlan{Action: mcpUnchanged}, nil
	}
	return mcpPlan{Action: mcpRegistered, apply: func(ctx context.Context) error {
		if _, errOut, runErr := runAgentCLI(ctx, dir, "", add[0], add[1:]...); runErr != nil {
			return fmt.Errorf("`%s` failed: %w: %s", shellJoin(add...), runErr, strings.TrimSpace(string(errOut)))
		}
		return nil
	}}, nil
}

type registrationScope uint8

const (
	missingScope registrationScope = iota
	requestedScope
	otherScope
)

// An effective entry in a project can mask the user registration. Check the
// effective server first so a conflict in the current project still refuses.
func installationRegistration(ctx context.Context, t agentplugin.Target, dir string, get []string, read verdict) (registrationScope, error) {
	effective, effectiveErr := lookupRegistration(ctx, t, dir, "", get, read)
	if t.Agent != agentplugin.AgentCodex {
		if effectiveErr == nil && effective == otherScope {
			return lookupRequestedScope(ctx, t, dir, get, read)
		}
		return effective, effectiveErr
	}

	var conflict *mcpConflictError
	if effectiveErr != nil && !errors.As(effectiveErr, &conflict) {
		return missingScope, effectiveErr
	}
	user, err := lookupRequestedScope(ctx, t, dir, get, read)
	if err != nil {
		return missingScope, err
	}
	if effectiveErr != nil {
		return missingScope, effectiveErr
	}
	if effective == missingScope && user == requestedScope {
		return missingScope, errors.New("the user registration is unavailable in the current project; pass --no-mcp to install only the skill")
	}
	return user, nil
}

// Inspect a user-wide entry outside the project. For a shadowed Claude
// project entry, retain the checkout and isolate the user profile instead.
func lookupRequestedScope(ctx context.Context, t agentplugin.Target, dir string, get []string, read verdict) (registrationScope, error) {
	scratch, err := os.MkdirTemp("", "cilock-mcp-scope-")
	if err != nil {
		return missingScope, err
	}
	inspectDir, configDir := scratch, ""
	if t.Agent == agentplugin.AgentCodex {
		// Even a TMPDIR inside the trusted repository must be a fresh project root.
		get = append(slices.Clone(get), "-c", "project_root_markers=[]")
	} else if t.Scope == agentplugin.ScopeProject {
		inspectDir, configDir = dir, scratch
	}
	state, lookupErr := lookupRegistration(ctx, t, inspectDir, configDir, get, read)
	var conflict *mcpConflictError
	if t.Agent == agentplugin.AgentCodex && errors.As(lookupErr, &conflict) {
		lookupErr = errors.New("the user-wide Codex registration for cilockd conflicts with this installation. To remove that user entry across all projects, run `codex mcp remove cilockd`. Check any project override separately, or pass --no-mcp to install only the skill")
	}
	if err := errors.Join(lookupErr, os.RemoveAll(scratch)); err != nil {
		return missingScope, err
	}
	if state == otherScope {
		return missingScope, fmt.Errorf("could not isolate the requested Claude registration scope; pass --no-mcp to install only the skill")
	}
	return state, nil
}

func lookupRegistration(ctx context.Context, t agentplugin.Target, dir, configDir string, get []string, read verdict) (registrationScope, error) {
	out, errOut, err := runAgentCLI(ctx, dir, configDir, get[0], get[1:]...)
	if err != nil {
		if missingRegistration(t.Agent, out, errOut) {
			return missingScope, nil
		}
		return missingScope, fmt.Errorf("could not ask %s whether %s is registered (`%s`: %v); pass --no-mcp to install only the skill", t.Agent.DisplayName(), mcpServerName, shellJoin(get...), err)
	}
	elsewhere, ours, remove, err := read(out, t.Scope)
	if err != nil {
		return missingScope, fmt.Errorf("could not read %s's answer to `%s` (%v); pass --no-mcp to install only the skill", t.Agent.DisplayName(), shellJoin(get...), err)
	}
	if !ours {
		return missingScope, &mcpConflictError{Agent: t.Agent, Remove: remove}
	}
	if elsewhere {
		return otherScope, nil
	}
	return requestedScope, nil
}

// Claude's get output names the effective scope and transport. Construct the
// remove command from the parsed scope, never from diagnostic text.
func claudeVerdict(out []byte, scope agentplugin.Scope) (bool, bool, string, error) {
	g := parseClaudeGet(out)
	if g.repeated {
		return false, false, "", errors.New("repeated registration field")
	}
	if g.scope == "" || g.typ == "" {
		return false, false, "", fmt.Errorf("no Scope or Type line")
	}
	label, _, _ := strings.Cut(g.scope, " (")
	existing, known := claudeScopes[label]
	if !known {
		return false, false, "", fmt.Errorf("unrecognized registration scope")
	}
	remove := shellJoin(clientClaude, mcpArg, "remove", mcpServerName, "-s", existing)
	if g.typ != "stdio" {
		return false, false, remove, nil // a remote server: not ours
	}
	if g.command == "" {
		return false, false, "", fmt.Errorf("a stdio entry with no Command line")
	}
	ours := g.command == binaryName && g.args == mcpArg && !g.hasEnv
	return ours && existing != string(scope), ours, remove, nil
}

// claudeGet is the part of `claude mcp get`'s answer claudeVerdict reads.
type claudeGet struct {
	scope, typ, command, args string
	hasEnv, repeated          bool
}

func parseClaudeGet(out []byte) claudeGet {
	var g claudeGet
	fields := map[string]*string{"Scope": &g.scope, "Type": &g.typ, "Command": &g.command, "Args": &g.args}
	seen := map[string]bool{}
	indent := -1
	for raw := range strings.SplitSeq(string(out), "\n") {
		line := strings.TrimLeft(raw, " ")
		depth := len(raw) - len(line)
		if depth != 0 && depth != 2 {
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		field := fields[key]
		if !ok || (field == nil && key != "Environment") {
			continue
		}
		if indent < 0 {
			indent = depth
		}
		if depth != indent {
			continue
		}
		if seen[key] {
			g.repeated = true
			return g
		}
		seen[key] = true
		if field == nil {
			g.hasEnv = true
		} else {
			*field = strings.TrimSpace(val)
		}
	}
	return g
}

// Claude reports the effective server with local > project > user precedence.
var claudeScopes = map[string]string{
	"Local config":   "local",
	"Project config": "project",
	"User config":    "user",
}

// Timeouts affect how long Codex waits. A tool filter changes which tools
// are available, so it cannot satisfy this registration.
func codexVerdict(out []byte, _ agentplugin.Scope) (bool, bool, string, error) {
	var entry struct {
		Name          string
		Enabled       bool
		EnabledTools  []string `json:"enabled_tools"`
		DisabledTools []string `json:"disabled_tools"`
		Transport     struct {
			Type     string
			Command  string
			Args     []string
			Env      map[string]string
			EnvVars  []string `json:"env_vars"`
			Cwd, URL *string
		}
	}
	if err := json.Unmarshal(out, &entry); err != nil {
		return false, false, "", fmt.Errorf("invalid MCP server description")
	}
	tr := entry.Transport
	ours := entry.Name == mcpServerName && entry.Enabled && entry.EnabledTools == nil && len(entry.DisabledTools) == 0 &&
		tr.Type == "stdio" && tr.Command == binaryName && slices.Equal(tr.Args, ourArgv[1:]) &&
		len(tr.Env) == 0 && len(tr.EnvVars) == 0 && tr.Cwd == nil && tr.URL == nil
	// An effective Codex lookup does not identify where this entry was defined.
	return false, ours, "", nil
}
