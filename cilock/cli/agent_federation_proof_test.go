// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The argv jade runs (jade/cmd/agent_aws.go federationProofArgv) parses and
// reaches the command: a bearer agent is refused by the command itself, not
// by flag parsing, and nothing reaches stdout.
func TestAgentFederationProofAcceptsJadeArgv(t *testing.T) {
	isolateAgentConfig(t)
	platform := agentExchangePlatform(t)
	saveTestAgent(t, platform.URL, time.Now().Add(time.Hour))

	var out, errOut bytes.Buffer
	cmd := AgentCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"federation-proof", "--audience", "sts.amazonaws.com", "--platform-url", platform.URL})
	err := cmd.Execute()
	require.ErrorContains(t, err, "bearer credential")
	assert.Empty(t, out.String())
	assert.NotContains(t, errOut.String(), "Usage:")
}

func TestAgentFederationProofRequiresAudience(t *testing.T) {
	isolateAgentConfig(t)
	var out bytes.Buffer
	cmd := AgentCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"federation-proof", "--platform-url", "https://p.example"})
	require.ErrorContains(t, cmd.Execute(), `"audience" not set`)
}
