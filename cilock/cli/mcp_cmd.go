package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/spf13/cobra"
)

// agentMCPTokenSource exchanges the enrolled agent's credential for the
// platform's MCP token (the exchange of `cilock agent bearer --resource`),
// and reuses it until a minute before it expires.
func agentMCPTokenSource(platformURL string) func(context.Context) (string, error) {
	var mu sync.Mutex
	var tok string
	var exp time.Time
	return func(context.Context) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if tok != "" && time.Until(exp) > time.Minute {
			return tok, nil
		}
		canon, err := mcptools.CanonicalPlatformURL(platformURL)
		if err != nil {
			return "", err
		}
		cred, err := auth.ResolveAgentCredential(platformURL)
		if err != nil {
			return "", err
		}
		if cred == nil {
			return "", fmt.Errorf("%w for %s; run `cilock enroll agent --tenant <tenant-uuid> --platform-url %s`", errNoAgent, auth.NormalizeURL(platformURL), auth.NormalizeURL(platformURL))
		}
		t, err := mcpBearerForAgent(platformURL, canon+"/mcp", cred)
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
		Short: "Serve MCP on stdio for an agent, relayed to cilockd's owner-only socket",
		Long: `Run as an MCP server an agent launches as a command. Each message on stdin
goes to the cilockd you started with "cilock -d", over a Unix socket only you
can open, and each answer comes back on stdout. The agent's own MCP token for
the platform is added to the calls cilockd relays; nothing else is read. With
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
	if err := mcpRelayUnsupported(runtime.GOOS); err != nil {
		return err
	}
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
	r := &cilockd.StdioRelay{Platform: canon, UID: uid, Bearer: agentMCPTokenSource(platform), Log: cmd.ErrOrStderr(), Version: Version}
	if s, err := cilockd.DefaultOwnerSocket(os.Getenv, uid); err != nil {
		// No per-user runtime directory: still a server that answers, so the
		// agent is told rather than left with a process that exited.
		r.Unreachable = err
	} else {
		r.Socket = s
	}
	return r.Run(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout())
}

// mcpRelayUnsupported refuses `cilock mcp` where there is no owner-only channel
// to the daemon yet. It never offers loopback TCP in its place: that is the
// listener another local user can race for.
func mcpRelayUnsupported(goos string) error {
	if goos != goosWindows {
		return nil
	}
	return errors.New("cilock mcp is not built for Windows yet: the owner-only channel there is a named pipe with an access list for your account alone (#25388), and it will not fall back to loopback TCP. Run cilock and your agent inside WSL2 until it lands")
}
