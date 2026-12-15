package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/spf13/cobra"
)

// agentMCPTokenSource, used only where cilockd cannot mint (the Windows named
// pipe: the system service has no enrollment custody yet, cilockd-mcp-token.md D2),
// exchanges the enrolled agent's credential for the
// platform's MCP token (the exchange of `cilock agent bearer --resource`),
// and reuses it until a minute before it expires.
func agentMCPTokenSource(platformURL string) func(context.Context) (string, error) {
	return agentMCPTokenSourceWith(platformURL, auth.ResolveAgentCredential, mcpBearerForAgent)
}

// agentMCPTokenSourceWith is agentMCPTokenSource with its credential store and
// exchange named, so a test can hold an exchange open.
func agentMCPTokenSourceWith(platformURL string, resolve func(string) (*auth.AgentCredential, error),
	exchange func(ctx context.Context, platformURL, resource string, cred *auth.AgentCredential) (string, error)) func(context.Context) (string, error) {
	// sem is a channel rather than a mutex so a caller whose request is
	// cancelled stops waiting for another caller's exchange, as enrolledMinter
	// does (#25753).
	sem := make(chan struct{}, 1)
	var tok string
	var exp time.Time
	return func(ctx context.Context) (string, error) {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return "", ctx.Err()
		}
		defer func() { <-sem }()
		// Cancelled while it waited: start no exchange of its own.
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if tok != "" && time.Until(exp) > time.Minute {
			return tok, nil
		}
		canon, err := mcptools.CanonicalPlatformURL(platformURL)
		if err != nil {
			return "", err
		}
		cred, err := resolve(platformURL)
		if err != nil {
			return "", err
		}
		if cred == nil {
			return "", fmt.Errorf("%w for %s; run `cilock enroll agent --tenant <tenant-uuid> --platform-url %s`", errNoAgent, auth.NormalizeURL(platformURL), auth.NormalizeURL(platformURL))
		}
		t, err := exchange(ctx, platformURL, canon+"/mcp", cred)
		if err != nil {
			return "", err
		}
		e, ok := jwtExpiry(t)
		if !ok {
			e = time.Now().Add(5 * time.Minute)
		}
		tok, exp = t, e
		return tok, nil
	}
}

// MCPCmd is `cilock mcp`: the stdio server, and with a first word `config` the
// registration line for a coding agent. It is one command that reads its first
// word, not a parent with a runnable body: an agent's config spells the server
// as `cilock mcp`, and CLI-1 (formal/cilock-cli) holds a command with children
// to not run.
func MCPCmd() *cobra.Command {
	var platformURL string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "mcp [config [client]]",
		Short: "Serve MCP on stdio for an agent, relayed to cilockd's owner-only socket or pipe",
		Long: `Run as an MCP server an agent launches as a command. Each message on stdin
goes to cilockd over a channel only you can open (a Unix socket, started with
"cilock -d", or on Windows the named pipe of the cilockd service), and each answer comes back on stdout. The token for the platform's
hosted tools is cilockd's own, minted from the agent you enrolled; this command
reads and sends no credential on Linux and macOS (on Windows it still sends
the enrolled agent's token). With
no cilockd to reach it still answers, telling the agent how to start it, and
never falls back to loopback TCP.

"cilock mcp config [client]" prints the line that adds this server to a coding
agent (` + mcpClientIDs() + `), and writes nothing.`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				if args[0] != mcpConfigArg {
					return fmt.Errorf("unknown argument %q: run `cilock mcp` as the server, or `cilock mcp config [client]`", args[0])
				}
				return printMCPConfig(cmd, args[1:], platformURL, asJSON)
			}
			if asJSON {
				return errors.New("--json applies to `cilock mcp config`; the server speaks JSON-RPC on stdout and nothing else")
			}
			return runMCPRelay(cmd, platformURL)
		},
	}
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	cmd.Flags().BoolVar(&asJSON, "json", false, "With config: print JSON, with what was run for real")
	return cmd
}

// runMCPRelay is the server: stdin to the owner-only socket and back.
func runMCPRelay(cmd *cobra.Command, platformURL string) error {
	// An entry still at the old loopback URL is a second cilockd registration
	// that reaches no cilockd (cilockd-mcp-socket.md D13). Stderr only: stdout
	// is the JSON-RPC stream.
	cwd, home := staleRoots()
	warnStaleRegistrations(cmd.ErrOrStderr(), "cilock mcp", cwd, home)
	platform := platformURL
	if platform == "" {
		platform = config.DefaultPlatformURL
	}
	canon, err := mcptools.CanonicalPlatformURL(platform)
	if err != nil {
		return fmt.Errorf("--platform-url: %w", err)
	}
	uid := os.Geteuid()
	r := &cilockd.StdioRelay{Platform: canon, UID: uid, Log: cmd.ErrOrStderr(), Version: Version}
	if runtime.GOOS == goosWindows {
		// No owner-socket minting there yet: the shim keeps sending the enrolled
		// agent's token, which the pipe daemon verifies and relays as before.
		r.Bearer = agentMCPTokenSource(platform)
	}
	if ch, err := cilockd.DefaultOwnerChannel(os.Getenv, uid); err != nil {
		// No per-user runtime directory: still a server that answers, so the
		// agent is told rather than left with a process that exited.
		r.Unreachable = err
	} else {
		r.Channel = &ch
	}
	return r.Run(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout())
}
