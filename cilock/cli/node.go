package cli

import (
	"fmt"

	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/spf13/cobra"
)

// defaultNodeStateDir and defaultTPMDevice: node_paths_*.go

// cmdEnroll names both `cilock enroll` and `cilock node enroll`.
const cmdEnroll = "enroll"

// NodeCmd groups the ALPS 2 node commands (plan alps2-linux-v5.md §4).
func NodeCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "node", Short: "ALPS 2 node: TPM registration of this host"}
	cmd.AddCommand(nodeEnrollCmd(), nodeStatusCmd(), nodeVouchAgentCmd())
	return cmd
}

func nodeFlags(cmd *cobra.Command, device, stateDir *string) {
	cmd.Flags().StringVar(device, "tpm-device", defaultTPMDevice, "TPM device (the kernel resource manager)")
	cmd.Flags().StringVar(stateDir, "state-dir", defaultNodeStateDir, "private (0700) directory for the node's key blobs and registration")
}

// ekTypeUsage is --ek-type's help, the same on setup, status and enroll.
const ekTypeUsage = "endorsement key: rsa-2048, ecc-nist-p256 or ecc-nist-p384 (default: the type this node enrolled with, else the strongest the TPM holds a certificate for, else rsa-2048)"

func nodeEnrollCmd() *cobra.Command {
	var device, stateDir, platformURL, tenant, ekType string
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
			st, err := nodeenroll.Enroll(cmd.Context(), tpm, &nodeenroll.Client{BaseURL: platformURL}, stateDir, tenant, ekType)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "registered in tenant %s with the %s EK and %s node keys: node-registration %s\n", st.TenantID, st.EKKeyType, st.KeyAlgorithm, st.RegistrationGitoid)
			return err
		},
	}
	nodeFlags(cmd, &device, &stateDir)
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	cmd.Flags().StringVar(&tenant, "tenant", "", "ID of the tenant the EK was approved in (required)")
	cmd.Flags().StringVar(&ekType, "ek-type", "", ekTypeUsage)
	_ = cmd.MarkFlagRequired("tenant")
	return cmd
}

func nodeStatusCmd() *cobra.Command {
	var device, stateDir, platformURL, ekType string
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
				platformURL: platformURL, offline: offline, ekType: ekType})
		},
	}
	nodeFlags(cmd, &device, &stateDir)
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "platform this node registered with, asked about the registration (default "+config.DefaultPlatformURL+")")
	cmd.Flags().BoolVar(&offline, "offline", false, "do not ask the platform; the platform line reads unknown")
	cmd.Flags().StringVar(&ekType, "ek-type", "", ekTypeUsage)
	return cmd
}
