package cli

import (
	"fmt"

	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/spf13/cobra"
)

const defaultNodeStateDir = "/var/lib/cilockd/node"

// cmdEnroll names both `cilock enroll` and `cilock node enroll`.
const cmdEnroll = "enroll"

// NodeCmd groups the ALPS 2 node commands (plan alps2-linux-v5.md §4).
func NodeCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "node", Short: "ALPS 2 node: TPM registration of this host"}
	cmd.AddCommand(nodeEnrollCmd(), nodeStatusCmd())
	return cmd
}

func nodeFlags(cmd *cobra.Command, device, stateDir *string) {
	cmd.Flags().StringVar(device, "tpm-device", "/dev/tpmrm0", "TPM device (the kernel resource manager)")
	cmd.Flags().StringVar(stateDir, "state-dir", defaultNodeStateDir, "private (0700) directory for the node's key blobs and registration")
}

func nodeEnrollCmd() *cobra.Command {
	var device, stateDir, platformURL, tenant string
	cmd := &cobra.Command{
		Use:   cmdEnroll,
		Short: "Register this host's TPM with the platform (the EK must already be approved)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			tpm, err := nodetpm.OpenDevice(device)
			if err != nil {
				return err
			}
			defer func() { _ = tpm.Close() }()
			if platformURL == "" {
				platformURL = config.DefaultPlatformURL
			}
			st, err := nodeenroll.Enroll(cmd.Context(), tpm, &nodeenroll.Client{BaseURL: platformURL}, stateDir, tenant)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "registered in tenant %s: node-registration %s\n", st.TenantID, st.RegistrationGitoid)
			return err
		},
	}
	nodeFlags(cmd, &device, &stateDir)
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	cmd.Flags().StringVar(&tenant, "tenant", "", "ID of the tenant the EK was approved in (required)")
	_ = cmd.MarkFlagRequired("tenant")
	return cmd
}

func nodeStatusCmd() *cobra.Command {
	var device, stateDir, platformURL string
	var offline bool
	// The Short text and flags are the published CLI surface (cli_surface.json,
	// proved in formal/cilock-cli); --json joins them with its own regeneration.
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Print the EK fingerprint an approver compares, and this node's registration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if platformURL == "" {
				platformURL = config.DefaultPlatformURL
			}
			return runNodeStatus(cmd.Context(), cmd.OutOrStdout(), nodeStatusOptions{device: device, stateDir: stateDir,
				platformURL: platformURL, offline: offline})
		},
	}
	nodeFlags(cmd, &device, &stateDir)
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "platform this node registered with, asked about the registration (default "+config.DefaultPlatformURL+")")
	cmd.Flags().BoolVar(&offline, "offline", false, "do not ask the platform; the platform line reads unknown")
	return cmd
}
