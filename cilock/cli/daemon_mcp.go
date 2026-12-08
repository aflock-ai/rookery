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
	"io"
	"os"
	"path/filepath"
	"sort"
	"text/tabwriter"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/spf13/cobra"
)

// daemonToolTree is the command tree one cilockd MCP tool call runs on. It is
// a fresh tree per call, so no flag value outlives the call that set it.
func daemonToolTree() *cobra.Command { return newRoot(true) }

// daemonToolPreRun replaces the root's process setup for a tool call. The
// daemon process already ran keyguard at start; per call it sends the
// attestation log to the call's own stderr and fixes policy hardening to
// enforce, so neither a flag nor the daemon's environment can downgrade a
// verification the caller asked for.
func daemonToolPreRun(cmd *cobra.Command, logger *logrusLogger) error {
	logger.l.Out = cmd.ErrOrStderr()
	if err := logger.SetLevel("info"); err != nil {
		return err
	}
	return applyPolicyHardening(policyHardeningEnforce)
}

// daemonMCPRegistry derives the tool set from the tree tool calls run on.
func daemonMCPRegistry() (*mcptools.Registry, error) {
	table, err := mcpToolClasses()
	if err != nil {
		return nil, err
	}
	return mcptools.Build(daemonToolTree(), table)
}

// daemonMCPDispatcher answers tools/call for the listener.
func daemonMCPDispatcher() (*mcptools.Dispatcher, error) {
	reg, err := daemonMCPRegistry()
	if err != nil {
		return nil, err
	}
	return mcptools.NewDispatcher(reg, daemonToolTree, daemonToolEnv).WithInstalledPlatform(daemonInstalledPlatform())
}

// daemonTools is the listener's command tools: the registry's listing, and
// the dispatcher's outcome rendered as a tools/call result.
type daemonTools struct {
	reg *mcptools.Registry
	d   *mcptools.Dispatcher
}

func (t daemonTools) ListTools() map[string]any { return t.reg.ListTools() }

func (t daemonTools) Call(ctx context.Context, name string, args json.RawMessage) (map[string]any, bool) {
	return t.d.Call(ctx, name, args).CallToolResult()
}

// daemonConfig is everything the listener serves with, built from its
// arguments and the compiled-in tool table alone: no listener, store or
// environment is read, so a test or an extractor gets the served surface.
// The live class is LiveTool, so an unregistered uid reaches only the live
// tools; the daemon's own status and identity shadow any command of the
// same name (cilockd.newMCPServer).
func daemonConfig(id *cilockd.Identity, platform, version string) (cilockd.Config, error) {
	reg, err := daemonMCPRegistry()
	if err != nil {
		return cilockd.Config{}, err
	}
	d, err := mcptools.NewDispatcher(reg, daemonToolTree, daemonToolEnv).WithInstalledPlatform(platform)
	if err != nil {
		return cilockd.Config{}, err
	}
	live := map[string]bool{}
	for _, n := range reg.LiveToolNames() {
		live[n] = true
	}
	// The relay reaches the installed platform's MCP and nothing a caller
	// names; WithInstalledPlatform has already refused a non-origin.
	canon, err := mcptools.CanonicalPlatformURL(platform)
	if err != nil {
		return cilockd.Config{}, err
	}
	return cilockd.Config{Identity: id, Registry: cilockd.DirRegistry(cilockd.EntriesDir),
		LiveTool: func(name string) bool { return live[name] }, Tools: daemonTools{reg: reg, d: d},
		PlatformURL: platform, Version: version, Hosted: &cilockd.Relay{Endpoint: canon + "/mcp", Platform: canon}}, nil
}

// installedPlatformEnv names the platform the daemon was installed with. It
// is read from the daemon's own environment, which the root-owned init unit
// sets, and never from a caller: a live tool call's environment is built
// from nothing (daemonToolEnv).
const installedPlatformEnv = "CILOCKD_PLATFORM_URL"

// daemonInstalledPlatform is the operator's CILOCKD_PLATFORM_URL, else
// cilock's compiled-in platform.
func daemonInstalledPlatform() string {
	if v, ok := mcptools.LookupDaemonEnv(installedPlatformEnv); ok {
		return v
	}
	return config.DefaultPlatformURL
}

// daemonToolEnv is the whole environment of one live tool call: every home,
// config and cache root, and the cilock state directory, inside the call's
// private directory. The daemon's own environment, PATH included, is not
// inherited, so a live command finds no session, agent, keychain or jctl
// config, and cannot exec by bare name.
func daemonToolEnv(dir string) ([]string, error) {
	state := filepath.Join(dir, "state")
	tmp := filepath.Join(dir, "tmp")
	for _, d := range []string{state, tmp} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return nil, err
		}
	}
	env := []string{"CILOCK_STATE_DIR=" + state, "CILOCK_SKIP_VERSION_CHECK=1"}
	for _, k := range []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"} {
		env = append(env, k+"="+dir)
	}
	for _, k := range []string{"TMPDIR", "TMP", "TEMP"} {
		env = append(env, k+"="+tmp)
	}
	return env, nil
}

// daemonCaller returns the verified caller when cmd runs as a cilockd tool
// call. The CLI never puts one on its context, so outside the daemon this is
// always false and every command behaves exactly as before.
func daemonCaller(cmd *cobra.Command) (mcptools.Caller, bool) {
	ctx := cmd.Context()
	if ctx == nil {
		return mcptools.Caller{}, false
	}
	return mcptools.CallerFrom(ctx)
}

// sessionNotVisible is what the daemon says about a caller's platform session:
// the human session stays in the human's uid (cilock-d.md §3.4), and the
// daemon reads no other uid's credential store, so it does not know.
const sessionNotVisible = "not-visible-to-daemon"

const callerStoresHint = "the daemon never reads another uid's credential store; run `cilock %s` in your own shell to check your session and enrolled agent"

type daemonWhoamiJSON struct {
	PlatformURL string          `json:"platform_url"`
	Caller      mcptools.Caller `json:"caller"`
	Session     string          `json:"session"`
	Hint        string          `json:"hint"`
}

// writeDaemonWhoami is `cilock whoami` answered by cilockd: who the daemon
// verified the caller to be, and nothing read from any store.
func writeDaemonWhoami(out io.Writer, url string, asJSON bool, c mcptools.Caller) error {
	w := daemonWhoamiJSON{PlatformURL: auth.NormalizeURL(url), Caller: c, Session: sessionNotVisible,
		Hint: fmt.Sprintf(callerStoresHint, "whoami")}
	if asJSON {
		return writeJSON(out, w)
	}
	_, err := fmt.Fprintf(out, "caller:   %s (%s, verified by %s)\nplatform: %s\nsession:  %s\n%s\n",
		c.DisplayName(), c.Key(), c.VerifiedBy, w.PlatformURL, w.Session, w.Hint)
	return err
}

// checkDaemonCaller is doctor's identity check under cilockd: it names the
// verified caller and skips the store checks rather than run them against
// the daemon's own stores.
func checkDaemonCaller(report *DoctorReport, c mcptools.Caller) {
	report.add(DoctorCheck{
		Name:   checkNameLoggedIn,
		Status: doctorSkip,
		Detail: fmt.Sprintf("cilockd answered for %s (%s, verified by %s); session %s", c.DisplayName(), c.Key(), c.VerifiedBy, sessionNotVisible),
		Hint:   fmt.Sprintf(callerStoresHint, "doctor"),
	})
	report.add(DoctorCheck{
		Name:   checkNameUploadAuth,
		Status: doctorSkip,
		Detail: "upload authorization depends on the caller's session, which the daemon does not read",
		Hint:   fmt.Sprintf(callerStoresHint, "doctor"),
	})
}

// mcpParityRow is one line of `cilock daemon mcp-parity --json`.
type mcpParityRow struct {
	Tool    string         `json:"tool"`
	Command string         `json:"command"`
	Class   mcptools.Class `json:"class"`
	Reason  string         `json:"reason"`
	Flags   []string       `json:"flags"`
}

// mcpParityReport is the whole `cilock daemon mcp-parity --json` document.
type mcpParityReport struct {
	Tools []mcpParityRow `json:"tools"`
}

func daemonMCPParityCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "mcp-parity",
		Short: "List every cilockd MCP tool, the command it runs, and whether it is live or deferred",
		Long: `List every cilock command as the cilockd MCP tool that carries it: the tool
name, the command, its class and the reason for it. A live tool runs the
command's own code in the daemon for a verified caller. A deferred tool exists
with the command's full input schema and is refused until the daemon holds
credentials (it runs caller code, signs, or reads, writes or uses a credential).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			reg, err := daemonMCPRegistry()
			if err != nil {
				return err
			}
			rows := []mcpParityRow{}
			for _, t := range reg.Tools() {
				props, _ := t.InputSchema["properties"].(map[string]any)
				flags := make([]string, 0, len(props))
				for name := range props {
					flags = append(flags, name)
				}
				sort.Strings(flags)
				rows = append(rows, mcpParityRow{Tool: t.Name, Command: "cilock " + t.Path, Class: t.Class, Reason: t.Reason, Flags: flags})
			}
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(mcpParityReport{Tools: rows})
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			if _, err := fmt.Fprintln(tw, "TOOL\tCLASS\tREASON"); err != nil {
				return err
			}
			for _, r := range rows {
				if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\n", r.Tool, r.Class, r.Reason); err != nil {
					return err
				}
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the report as JSON")
	return cmd
}
