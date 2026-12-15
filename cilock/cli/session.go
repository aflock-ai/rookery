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
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/aflock-ai/rookery/cilock/agentevent"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/spf13/cobra"
)

// sessionCommandName is the group's name; updatecheck.go skips the release
// check for it, since hooks and every attested action run it.
const sessionCommandName = "session"

// sessionHookBudget bounds one hook run; a hook must never hold the agent.
const sessionHookBudget = 20 * time.Second

// SessionCmd keeps the log of the coding-agent session this process runs in
// (docs/design/planned/agent-sessions.md section 4).
func SessionCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   sessionCommandName,
		Short: "Keep the append-only log of the coding-agent session this process runs in",
		Long: `session keeps a local, append-only log of one coding-agent session: every line
the harness writes to its transcript is a record with a salted leaf hash, and the
log has RFC 6962 tree heads.

The harness session is found from CLAUDE_CODE_SESSION_ID (Claude Code) or
CODEX_THREAD_ID (Codex); CILOCK_SESSION_ID selects a session when neither names
one. A session belongs to the enrolled agent that started it.`,
		PersistentPostRun: func(*cobra.Command, []string) {},
	}
	cmd.AddCommand(sessionStartCmd(), sessionCurrentCmd(), sessionEndCmd())
	return cmd
}

type sessionFlags struct {
	adapter, harness, transcript, platformURL string
	hook                                      bool
	// began is when the command began, read before the hook payload: an end
	// that began before the session's current opening is stale.
	began time.Time
}

func (f *sessionFlags) add(cmd *cobra.Command, transcript bool) {
	cmd.Flags().StringVar(&f.adapter, "adapter", "", "the harness: claude-code or codex (default: from the environment)")
	cmd.Flags().StringVar(&f.harness, "harness-session", "", "the harness's own session id (default: from the environment)")
	cmd.Flags().StringVar(&f.platformURL, "platform-url", "", "platform the enrolled agent signs for (default "+config.DefaultPlatformURL+")")
	cmd.Flags().BoolVar(&f.hook, "hook", false, "read a Claude Code or Codex hook payload on stdin and always exit 0")
	if transcript {
		cmd.Flags().StringVar(&f.transcript, "transcript", "", "the harness's transcript file (default: found under the harness's directory)")
	}
}

// resolve fills adapter, harness and transcript from a hook payload or the
// environment, where flags left them empty.
func (f *sessionFlags) resolve(cmd *cobra.Command) error {
	if f.hook {
		ctx, cancel := context.WithTimeout(cmd.Context(), sessionHookBudget)
		defer cancel()
		p, err := agentevent.ParseWithin(ctx, cmd.InOrStdin())
		if err != nil {
			return err
		}
		f.harness = firstNonEmpty(f.harness, p.SessionID)
		f.transcript = firstNonEmpty(f.transcript, p.TranscriptPath)
	}
	if f.adapter == "" || f.harness == "" {
		// Both harness ids set is decided by the nearest harness ancestor,
		// never resolved through CILOCK_SESSION_ID: that would name the outer
		// harness's session for an action the inner one runs.
		a, h, err := harnessFromEnv()
		if err != nil {
			return err
		}
		if f.harness == "" && f.adapter != "" && a != "" && f.adapter != a {
			return withExit(exitUsage, fmt.Errorf("--adapter %s names no harness session: the environment names a %s session; pass --harness-session", f.adapter, a))
		}
		f.adapter, f.harness = firstNonEmpty(f.adapter, a), firstNonEmpty(f.harness, h)
	}
	if f.adapter != "" && !slices.Contains(agentevent.Adapters, f.adapter) {
		return withExit(exitUsage, fmt.Errorf("--adapter %q is not one of %v", f.adapter, agentevent.Adapters))
	}
	return nil
}

// sameAdapter refuses an --adapter that is not the adapter of the agent's own
// session of f.harness; another agent's record is never described.
func (f *sessionFlags) sameAdapter(st agentevent.Store) error {
	s, err := st.Lookup(f.harness)
	if err != nil {
		return nil //nolint:nilerr // no record to compare; the close answers for it
	}
	if s.Agent != st.Agent || f.adapter == "" || s.Adapter == "" || s.Adapter == f.adapter {
		return nil // nothing to compare; the close itself refuses another agent's record
	}
	return withExit(exitUsage, fmt.Errorf("--adapter %s does not name this harness session, a %s session", f.adapter, s.Adapter))
}

// sessionNow is the clock a session command reads when it begins; tests
// replace it.
var sessionNow = time.Now

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// sessionPrincipal is the SPIFFE ID of the agent enrolled for platform, read
// from the local store; a session is minted only for it. Tests replace it.
var sessionPrincipal = func(platform string) (string, error) {
	if platform == "" {
		platform = config.DefaultPlatformURL
	}
	cred, err := auth.LookupAgent(platform)
	if err != nil {
		return "", err
	}
	if cred == nil || cred.TrustDomain == "" {
		return "", fmt.Errorf("no redeemed agent principal is enrolled for %s; a session belongs to an enrolled agent", auth.NormalizeURL(platform))
	}
	return agentSPIFFEID(cred), nil
}

// agentSPIFFEID is the SPIFFE ID an enrolled agent credential signs as.
func agentSPIFFEID(cred *auth.AgentCredential) string {
	return "spiffe://" + cred.TrustDomain + "/tenant/" + cred.TenantID + "/agent/" + cred.AgentID
}

func (f *sessionFlags) store() (agentevent.Store, error) {
	principal, err := sessionPrincipal(f.platformURL)
	if err != nil {
		return agentevent.Store{}, err
	}
	st, err := agentSessionStore(principal)
	st.Adapter = f.adapter
	return st, err
}

// sessionAction runs act; under --hook a failure is one line on stderr and
// the exit is 0, so a hook never stops the agent it observes. Reading stdin is
// bounded by sessionHookBudget; every store step is atomic and bounded by its
// lock wait, and the harness's own hook timeout bounds the rest. The action is
// never abandoned mid-way and reported as failed while it completes.
func sessionAction(name string, f *sessionFlags, act func(*cobra.Command) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, _ []string) error {
		f.began = sessionNow()
		err := f.resolve(cmd)
		if err == nil {
			err = act(cmd)
		}
		if err != nil && f.hook {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "cilock session %s: %v (the agent is not blocked)\n", name, err)
			return nil
		}
		return err
	}
}

func sessionStartCmd() *cobra.Command {
	f := &sessionFlags{}
	cmd := &cobra.Command{
		Use:   "start",
		Short: "Start (or find) the log of this coding-agent session and print its head",
		Long: `start mints the session of the harness session on first sight, binds it to
the harness's transcript file, reads the transcript, and prints the session as
cilock session current does. Run again, it finds the same session. A process
that inherited CILOCK_SESSION_ID from an open session of the same agent starts
a child of it.`,
		Example:           "  # from a Claude Code SessionStart hook\n  cilock session start --hook --adapter claude-code",
		Args:              cobra.NoArgs,
		RunE:              sessionAction("start", f, func(cmd *cobra.Command) error { return startSession(cmd, f) }),
		PersistentPostRun: func(*cobra.Command, []string) {},
	}
	f.add(cmd, true)
	return cmd
}

func startSession(cmd *cobra.Command, f *sessionFlags) error {
	st, err := f.store()
	if err != nil {
		return err
	}
	// The transcript is settled before anything is minted or reopened, so a
	// start that fails on it changes no session.
	if f.transcript == "" {
		f.transcript, err = agentevent.Locate(f.adapter, f.harness)
	} else {
		// The harness may not have written it yet; Begin checks the file in
		// full when it exists, and every sync does.
		err = agentevent.CheckTranscriptPath(f.adapter, f.harness, f.transcript)
	}
	if err != nil {
		return err
	}
	// The opening is dated when this start began, before any transcript I/O,
	// so an end hook that began after it is never taken for an earlier one.
	st.Now = func() time.Time { return f.began }
	if f.hook {
		st.Tier = agentevent.TierHooks
	}
	got, err := st.Begin(f.harness, os.Getenv("CILOCK_SESSION_ID"), f.transcript)
	if err != nil {
		return err
	}
	if got.Capped {
		return agentevent.ErrCapped
	}
	if got.Minted {
		// The consent baseline is read before any of the session's records
		// can be uploaded (session_upload.go, consent).
		platform := f.platformURL
		if platform == "" && !cmd.Flags().Changed("platform-url") {
			platform = config.DefaultPlatformURL
		}
		recordStartCapture(st, f.harness, platform, got.Synced.State.Transcript)
	}
	return printSessionReport(cmd, st, f.harness, got.Session, got.Synced)
}

func sessionCurrentCmd() *cobra.Command {
	f := &sessionFlags{}
	cmd := &cobra.Command{
		Use:   "current",
		Short: "Print the live session of this process and its current tree head",
		Long: `current reads the transcript of the live session this process runs in, advances
its log, and prints one JSON object: the session, the harness, the epoch and the
tree head. A rewritten transcript starts the next epoch and says so ("rewrote").
It exits non-zero when no live session of the enrolled agent is found.`,
		Example: "  cilock session current",
		Args:    cobra.NoArgs,
		RunE: sessionAction("current", f, func(cmd *cobra.Command) error {
			st, err := f.store()
			if err != nil {
				return err
			}
			harness, s, err := st.Live(os.Getenv("CILOCK_SESSION_ID"), f.harness)
			if err != nil {
				return err
			}
			if f.adapter != "" && s.Adapter != "" && s.Adapter != f.adapter {
				return withExit(exitUsage, fmt.Errorf("--adapter %s does not name the live session, a %s session", f.adapter, s.Adapter))
			}
			return printSession(cmd, st, harness, s)
		}),
		PersistentPostRun: func(*cobra.Command, []string) {},
	}
	f.add(cmd, false)
	return cmd
}

// endSyncBudget is how long an end may spend syncing the transcript before
// it gives up and leaves the session open; tests shorten it.
var endSyncBudget = 2 * time.Second

func sessionEndCmd() *cobra.Command {
	f := &sessionFlags{}
	cmd := &cobra.Command{
		Use:     "end",
		Short:   "End the session of this harness session",
		Long:    "end reads the transcript's new lines into the log and closes the session at that head: no attested action carries it, and no child starts under it, until the harness resumes it. An end that cannot sync within 2s leaves the session open.",
		Example: "  # from a Claude Code SessionEnd hook\n  cilock session end --hook --adapter claude-code",
		Args:    cobra.NoArgs,
		RunE: sessionAction("end", f, func(*cobra.Command) error {
			st, err := f.store()
			if err != nil {
				return err
			}
			if err := f.sameAdapter(st); err != nil {
				return err
			}
			// The end reads the transcript's new lines first, so the closed
			// head carries the final turn, within endSyncBudget of when the
			// end began: Codex gives SessionEnd at most 3s. Past it the
			// session is left open rather than closed at a stale head.
			// A resume that opened the session after this end began (before
			// its payload was read) makes the end stale: it closes nothing.
			return st.EndSynced(f.harness, f.began, f.began.Add(endSyncBudget))
		}),
		PersistentPostRun: func(*cobra.Command, []string) {},
	}
	f.add(cmd, false)
	return cmd
}

// sessionReport is what start and current print.
type sessionReport struct {
	Session        string          `json:"session"`
	Agent          string          `json:"agent"`
	Parent         string          `json:"parent,omitempty"`
	Harness        string          `json:"harness"`
	HarnessSession string          `json:"harnessSession"`
	Epoch          int             `json:"epoch"`
	TreeHead       agentevent.Head `json:"treeHead"`
	Rewrote        bool            `json:"rewrote,omitempty"`
}

func printSession(cmd *cobra.Command, st agentevent.Store, harness string, s agentevent.Session) error {
	synced, err := st.Sync(harness)
	if err != nil {
		return err
	}
	return printSessionReport(cmd, st, harness, s, synced)
}

func printSessionReport(cmd *cobra.Command, st agentevent.Store, harness string, s agentevent.Session, synced agentevent.Synced) error {
	b, err := json.Marshal(sessionReport{
		Session: s.ID, Agent: s.Agent, Parent: s.Parent, Harness: firstNonEmpty(s.Adapter, st.Adapter),
		HarnessSession: harness, Epoch: synced.State.Epoch, TreeHead: synced.State.Head, Rewrote: synced.Rewrote,
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), string(b))
	return err
}

// agentSessionStore is the session store, minting for agent. The node is
// agentevent.NoNode: no unprivileged process can read the node's
// registration.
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
