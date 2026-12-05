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
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/aflock-ai/rookery/cilock/agentevent"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/spf13/cobra"
)

const agentSessionAttestor = "agent-session"

// agentEventCommandName is the leaf name; updatecheck.go skips the release
// check for it.
const agentEventCommandName = "event"

// agentEventBudget bounds one hook run end to end, signing included. Hooks are
// registered async, so the agent never waits on it either way.
const agentEventBudget = 60 * time.Second

// AgentEventCmd signs one agent-session checkpoint from a harness hook
// payload on stdin. It always exits 0: a hook must never block or fail the
// agent's session (docs/design/planned/agent-work-provenance.md §6).
func AgentEventCmd() *cobra.Command {
	var adapter, platformURL string
	cmd := &cobra.Command{
		Use:   agentEventCommandName,
		Short: "Sign one agent-session checkpoint from a coding-agent hook payload on stdin",
		Long: `event reads one hook payload (Claude Code or Codex) on stdin, maps the event
to an agent-session checkpoint, and signs it as the enrolled agent:

  SessionStart (startup or clear)      start (resume and compact sign nothing)
  UserPromptSubmit naming a ticket     input-bound (refs and a salted prompt digest, never the text)
  Notification (permission or idle)    waiting on a human
  Stop                                 done-claimed
  SessionEnd                           end

Any other event signs nothing. A prompt that names no GitHub issue signs
nothing. The command always exits 0, and a failure is one line on stderr:
a provenance hook must never block or fail the agent it observes. It signs
with the same identity, timestamp authority and evidence store as
cilock attest against the platform.`,
		Example: `  # what a Claude Code hook runs
  cilock agent event --adapter claude-code < payload.json`,
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := runAgentEvent(cmd, adapter, platformURL); err != nil {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "cilock agent event: %v (nothing signed; the agent is not blocked)\n", err)
			}
			return nil
		},
		PersistentPostRun: func(*cobra.Command, []string) {},
	}
	cmd.Flags().StringVar(&adapter, "adapter", "claude-code", "the harness that sent the payload: "+strings.Join(agentevent.Adapters, " or "))
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "platform to sign against (default: cilock attest's platform)")
	return cmd
}

// agentEventTestFlags lets a test point the inner command at an offline file
// signer and an outfile. It is nil outside tests.
var agentEventTestFlags func(inner *cobra.Command) error

// agentEventRequireAgent refuses to sign unless an enrolled agent principal
// does. A hook runs in the background of the agent's session, so a human's
// `cilock login` on the same machine must never sign what the agent did.
// Only tests that sign with an offline file key turn it off.
var agentEventRequireAgent = true

// signingCommand carries the full `cilock attest` option set for one event.
// It is never registered in the tree, so `agent event` exposes two flags while
// signing exactly as `cilock attest` does.
func signingCommand(ctx context.Context, outer *cobra.Command, platformURL, workDir string) (*cobra.Command, *options.RunOptions, error) {
	o := &options.RunOptions{
		AttestorOptSetters:       make(map[string][]func(attestation.Attestor) (attestation.Attestor, error)),
		SignerOptions:            options.SignerOptions{},
		KMSSignerProviderOptions: options.KMSSignerProviderOptions{},
	}
	inner := &cobra.Command{Use: agentEventCommandName, SilenceErrors: true, SilenceUsage: true}
	o.AddFlags(inner)
	inner.SetContext(ctx)
	inner.SetIn(outer.InOrStdin())
	inner.SetOut(outer.OutOrStdout())
	inner.SetErr(outer.ErrOrStderr())
	if outer.Flags().Changed("platform-url") {
		if err := inner.Flags().Set("platform-url", platformURL); err != nil {
			return nil, nil, err
		}
	}
	// The collection is taken in the same directory the ticket refs were read
	// against, so one signed checkpoint never pairs one checkout's ticket with
	// another's working tree.
	if err := inner.Flags().Set("workingdir", workDir); err != nil {
		return nil, nil, err
	}
	if agentEventTestFlags != nil {
		if err := agentEventTestFlags(inner); err != nil {
			return nil, nil, err
		}
	}
	return inner, o, nil
}

// agentEvent is one payload read and its checkpoint mapped; the session is
// found only once the signer is known, since a new session's id is bound to
// it (sessions-by-observation.md §1.2).
type agentEvent struct {
	payload agentevent.Payload
	origin  string
	workDir string
}

// planAgentEvent reads the payload and checks it maps. ok is false for an
// event that signs nothing, which then reaches no platform.
func planAgentEvent(ctx context.Context, cmd *cobra.Command, adapter string) (agentEvent, bool, error) {
	payload, err := agentevent.ParseWithin(ctx, cmd.InOrStdin())
	if err != nil {
		return agentEvent{}, false, err
	}
	workDir, err := agentEventDir(payload.Cwd)
	if err != nil {
		return agentEvent{}, false, err
	}
	origin := gitHubOrigin(ctx, workDir)
	_, ok := agentevent.Map(adapter, payload, origin, agentevent.Session{})
	return agentEvent{payload, origin, workDir}, ok, nil
}

func runAgentEvent(cmd *cobra.Command, adapter, platformURL string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("internal error: %v", r)
		}
	}()
	if !slices.Contains(agentevent.Adapters, adapter) {
		return fmt.Errorf("--adapter %q is not one of %v", adapter, agentevent.Adapters)
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), agentEventBudget)
	defer cancel()
	cmd.SetContext(ctx)

	ev, ok, err := planAgentEvent(ctx, cmd, adapter)
	if err != nil || !ok {
		return err
	}
	signer, err := newAgentSigner(ctx, cmd, platformURL, ev.workDir)
	if err != nil {
		return err
	}
	st, err := agentSessionStore(signer.principal)
	if err != nil {
		return err
	}
	sess, err := st.Session(ev.payload.SessionID)
	if err != nil {
		return err
	}
	plan, ok := agentevent.Map(adapter, ev.payload, ev.origin, sess)
	if !ok {
		return nil
	}
	return signer.sign(ctx, agentevent.Args(plan, sess, ev.payload.SessionID, adapter))
}

// agentEventTestPrincipal stands in for the enrolled agent's SPIFFE ID when
// a test signs with an offline file key (agentEventRequireAgent false).
var agentEventTestPrincipal = "spiffe://cilock.test/tenant/00000000-0000-4000-8000-000000000001/agent/00000000-0000-4000-8000-000000000002"

// agentSigner signs one agent-session checkpoint as the enrolled agent.
type agentSigner struct {
	inner *cobra.Command
	o     *options.RunOptions
	// principal is the agent's SPIFFE ID, as the platform's credential
	// exchange answered it: the leaf that signs.
	principal string
}

// newAgentSigner resolves the signing identity before anything is signed, so
// a session id can be bound to it. It refuses every signer but an enrolled
// agent.
func newAgentSigner(ctx context.Context, cmd *cobra.Command, platformURL, workDir string) (*agentSigner, error) {
	inner, o, err := signingCommand(ctx, cmd, platformURL, workDir)
	if err != nil {
		return nil, err
	}
	if o.StepName == "" {
		o.StepName = agentSessionAttestor
	}
	o.Attestations = appendAttestor(o.Attestations, agentSessionAttestor)
	o.ResolvePlatformDefaults(inner)
	if err := o.AgentIdentityError(); err != nil {
		return nil, err
	}
	principal := o.ResolvedAgentPrincipal()
	if principal == "" && !agentEventRequireAgent {
		principal = agentEventTestPrincipal
	}
	if principal == "" {
		return nil, fmt.Errorf("no enrolled agent signs on this machine for %s; an agent-session checkpoint is signed only by the agent, never by a human login or a key", o.PlatformURL)
	}
	return &agentSigner{inner: inner, o: o, principal: principal}, nil
}

// sign signs args as the agent-session attestor's options. One signer signs
// once: the attestor's repeatable options would carry over to a second.
func (s *agentSigner) sign(ctx context.Context, args [][2]string) error {
	for _, kv := range args {
		if err := s.inner.Flags().Set(registry.AttestorFlagName(agentSessionAttestor, kv[0]), kv[1]); err != nil {
			return err
		}
	}
	if err := preRunGates(s.inner, s.o); err != nil {
		return err
	}
	providers := providersFromFlags("signer", s.inner.Flags())
	signers, err := loadRunSigners(ctx, s.o, providers)
	if err != nil {
		return fmt.Errorf("failed to load signers: %w", err)
	}
	return runRun(ctx, *s.o, []string{noopCommand}, map[string]bool{}, providers, signers...)
}

// agentSessionStore is the session store, minting for agent. The node is
// agentevent.NoNode: no unprivileged process can read the node's
// registration, and cilockd will answer it (sessions-by-observation.md §2).
func agentSessionStore(agent string) (agentevent.Store, error) {
	dir, err := agentSessionDir()
	if err != nil {
		return agentevent.Store{}, err
	}
	return agentevent.Store{Dir: dir, Agent: agent, Node: agentevent.NoNode}, nil
}

// agentSessionDir is where per-session records live: $CILOCK_STATE_DIR, else
// the user config dir, under agent-sessions. Never a working tree.
func agentSessionDir() (string, error) {
	base := os.Getenv("CILOCK_STATE_DIR")
	if base == "" {
		cfg, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(cfg, "cilock")
	}
	return filepath.Join(base, "agent-sessions"), nil
}

// gitRepoSelection are the variables that make git read a repository other
// than the one -C names.
var gitRepoSelection = []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE",
	"GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES",
	"GIT_DISCOVERY_ACROSS_FILESYSTEM", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"}

func withoutGitRepoSelection(env []string) []string {
	out := env[:0:0]
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if slices.Contains(gitRepoSelection, name) || strings.HasPrefix(name, "GIT_CONFIG_KEY_") || strings.HasPrefix(name, "GIT_CONFIG_VALUE_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// agentEventDir is the one directory an event is read and signed in: the
// payload's cwd when the harness sent one, else this process's. A cwd that is
// relative or not a directory is refused rather than replaced, since signing
// somewhere else would attest a tree the agent was not in.
func agentEventDir(cwd string) (string, error) {
	if cwd == "" {
		return os.Getwd()
	}
	if !filepath.IsAbs(cwd) {
		return "", fmt.Errorf("the payload's cwd %q is not an absolute path", cwd)
	}
	fi, err := os.Stat(cwd)
	if err != nil {
		return "", fmt.Errorf("the payload's cwd: %w", err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("the payload's cwd %q is not a directory", cwd)
	}
	return cwd, nil
}

// gitHubOrigin is "owner/repo" of the working tree's origin remote, or "" when
// there is none or it is not GitHub. A bare #N in a prompt is read against it.
// It asks `git remote get-url`, which returns the first URL Git fetches from;
// `git config --get remote.origin.url` returns the last of several.
func gitHubOrigin(ctx context.Context, dir string) string {
	if dir == "" || !filepath.IsAbs(dir) {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// #nosec G204 -- fixed argv, no shell; dir is an absolute path from the hook payload
	c := exec.CommandContext(ctx, "git", "-C", dir, "remote", "get-url", "origin")
	c.Env = withoutGitRepoSelection(os.Environ())
	out, err := c.Output()
	if err != nil {
		return ""
	}
	return agentevent.OriginFromRemote(string(out))
}
