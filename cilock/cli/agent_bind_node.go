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
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/spf13/cobra"
)

// nodeVoucherMax bounds the voucher read from stdin: one JSON line with a
// compact proof.
const nodeVoucherMax = 16 << 10

// AgentBindNodeCmd is `cilock agent bind-node`: this agent adds its own
// credential to a node's proof (from `cilock node vouch-agent`, on stdin) and
// presents both to the platform. The platform shows the agent under that node
// only when BOTH verify, for 72 hours. It changes who may push or land in no
// way.
func AgentBindNodeCmd() *cobra.Command {
	var platformURL string
	cmd := &cobra.Command{
		Use:   "bind-node",
		Short: "Show this agent under the approved node whose TPM key vouched for it (reads the node's proof on stdin)",
		Long: "Read one JSON line from `cilock node vouch-agent --agent <this agent>` on stdin and\n" +
			"present it with this agent's own credential. The platform checks the node's TPM-key\n" +
			"proof and the agent's credential, in one tenant, and only then records the node for\n" +
			"72 hours. It is display only: it changes who may push or land in no way.",
		Example:       "  cilock agent bind-node < voucher.json\n",
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if platformURL == "" {
				platformURL = config.DefaultPlatformURL
			}
			line, err := bufio.NewReader(io.LimitReader(cmd.InOrStdin(), nodeVoucherMax)).ReadBytes('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				return fmt.Errorf("cilock agent bind-node: reading the node's proof: %w", err)
			}
			var v auth.NodeVoucher
			if err := json.Unmarshal(line, &v); err != nil {
				return errors.New("cilock agent bind-node: stdin is not the one JSON line `cilock node vouch-agent` writes")
			}
			cred, err := auth.ResolveAgentCredential(platformURL)
			if err != nil {
				return fmt.Errorf("cilock agent bind-node: %w", err)
			}
			if cred == nil {
				return fmt.Errorf("cilock agent bind-node: no agent principal enrolled for %s", auth.NormalizeURL(platformURL))
			}
			if err := cred.CheckSigningEligibility(time.Now()); err != nil {
				return fmt.Errorf("cilock agent bind-node: agent %s (tenant %s) cannot be used: %w", cred.AgentID, cred.TenantID, err)
			}
			b, err := auth.BindAgentToNode(platformURL, *cred, v)
			if err != nil {
				return fmt.Errorf("cilock agent bind-node: %w", err)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "agent %s is shown under node approval %s (proved %s; shown for 72 hours)\n", b.AgentID, b.NodeApprovalID, b.BoundAt)
			return err
		},
	}
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	return cmd
}
