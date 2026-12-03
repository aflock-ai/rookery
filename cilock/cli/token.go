// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/spf13/cobra"
)

// TokenCmd is the one bearer verb for scripts and agents. It writes the
// credential this machine presents to the platform: the enrolled agent's
// short-lived bearer when an agent is enrolled for the platform (the same
// precedence signing uses), else the person's login session, from `cilock
// login` or a `jctl auth login` read through. It refuses a terminal.
func TokenCmd() *cobra.Command {
	var platformURL string
	var agentOnly bool
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Write this machine's platform bearer to a pipe (agent if enrolled, else your login)",
		Long: "Write the bearer this machine presents to the platform to stdout, followed by a newline,\n" +
			"and nothing else, for a program reading the pipe or an Authorization header.\n\n" +
			"An enrolled agent for the platform wins: its credential is exchanged and the short-lived\n" +
			"bearer is written, as `cilock run` signs as the agent. An agent that is stored but cannot\n" +
			"be used (pending, expired, refused) is an error, never a switch to your session. With no\n" +
			"agent, your login session's token is written (`cilock login`, or `jctl auth login`).\n" +
			"--agent-only writes the agent's bearer or fails, never a person's token; `cilock agent bearer`\n" +
			"is the same command.\n\n" +
			"The output is a live credential. It refuses to write to a terminal: pipe it, or capture it.",
		Example: "  tok=$(cilock token) && printf 'Authorization: Bearer %s\\n' \"$tok\" | curl -H @- https://platform.testifysec.com/api/goal?...\n" +
			"  cilock token --agent-only --platform-url https://platform.example.com | program-that-reads-it\n",
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return writeToken(cmd.OutOrStdout(), "cilock token", platformURL, agentOnly)
		},
	}
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	cmd.Flags().BoolVar(&agentOnly, "agent-only", false, "Write the enrolled agent's bearer or fail; never a person's token")
	return cmd
}
