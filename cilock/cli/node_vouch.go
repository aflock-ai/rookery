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
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/aflock-ai/rookery/cilock/internal/nodesign"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/aflock-ai/rookery/cilock/internal/nodevouch"
	"github.com/spf13/cobra"
)

// nodeVouchAgentCmd is `cilock node vouch-agent`: the node signs, with its
// TPM-held key, a proof that names one agent, and writes it as one JSON line.
// `cilock agent bind-node` reads that line and adds the agent's own
// credential; the platform shows the agent under this node only on both.
func nodeVouchAgentCmd() *cobra.Command {
	var device, stateDir, platformURL, agent string
	cmd := &cobra.Command{
		Use:   "vouch-agent",
		Short: "Sign, with this node's TPM key, a one-minute proof that one agent runs here (root)",
		Long: "Read this node's enrollment, ask the platform for a nonce, and sign a proof naming\n" +
			"--agent with the node key in the TPM. Write {tenant_id, registration_id, agent_id,\n" +
			"node_nonce, node_proof} as one JSON line to stdout. The line holds no secret, works\n" +
			"once for a minute, and places nothing alone. Pipe it into `cilock agent bind-node`\n" +
			"as the agent.",
		Example:       "  cilock node vouch-agent --agent <agent-id> | cilock agent bind-node\n",
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if platformURL == "" {
				platformURL = config.DefaultPlatformURL
			}
			st, err := nodeenroll.LoadState(stateDir)
			if err != nil {
				return fmt.Errorf("cilock node vouch-agent: reading this node's enrollment (run as root): %w", err)
			}
			if st == nil || st.TenantID == "" || st.RegistrationID == "" {
				return errors.New("cilock node vouch-agent: this host has no node enrollment with a registration; run `cilock node enroll` first")
			}
			tpm, err := nodetpm.OpenDevice(device)
			if err != nil {
				return err
			}
			defer func() { _ = tpm.Close() }()
			srk, err := nodetpm.CreateSRK(tpm)
			if err != nil {
				return err
			}
			defer nodetpm.Flush(tpm, srk)
			key, err := nodetpm.Load(tpm, srk, &st.Key)
			if err != nil {
				return fmt.Errorf("loading the node key: %w", err)
			}
			defer nodetpm.Flush(tpm, key)
			var signer crypto.Signer
			if signer, err = nodesign.NewCryptoSigner(tpm, key); err != nil {
				return err
			}
			v, err := nodevouch.Vouch(cmd.Context(), nil, platformURL, st.TenantID, st.RegistrationID, agent, signer, time.Now())
			if err != nil {
				return fmt.Errorf("cilock node vouch-agent: %w", err)
			}
			line, err := json.Marshal(v)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), string(line))
			return err
		},
	}
	nodeFlags(cmd, &device, &stateDir)
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "platform this node registered with (default "+config.DefaultPlatformURL+")")
	cmd.Flags().StringVar(&agent, "agent", "", "ID of the enrolled agent that runs on this node (required)")
	_ = cmd.MarkFlagRequired("agent")
	return cmd
}
