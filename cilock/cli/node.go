package cli

import (
	"bytes"
	"fmt"
	"io"

	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/spf13/cobra"
)

const defaultNodeStateDir = "/var/lib/cilock-node"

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
	var device, stateDir string
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Print the EK fingerprint an approver compares, and this node's registration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// The host facts come first and need no TPM, so a host whose TPM
			// cannot be opened still shows every other component.
			if err := writeHostFacts(cmd.OutOrStdout()); err != nil {
				return err
			}
			tpm, err := nodetpm.OpenDevice(device)
			if err != nil {
				return err
			}
			defer func() { _ = tpm.Close() }()
			return writeNodeStatus(cmd.OutOrStdout(), tpm, stateDir)
		},
	}
	nodeFlags(cmd, &device, &stateDir)
	return cmd
}

// writeNodeStatus builds the report in memory and writes it once, so a failed
// write is one checked error.
func writeNodeStatus(out io.Writer, tpm transport.TPM, stateDir string) error {
	var w bytes.Buffer
	if err := nodeStatus(&w, tpm, stateDir); err != nil {
		return err
	}
	_, err := out.Write(w.Bytes())
	return err
}

func nodeStatus(w *bytes.Buffer, tpm transport.TPM, stateDir string) error {
	ek, err := nodetpm.CreateEK(tpm)
	if err != nil {
		return err
	}
	defer nodetpm.Flush(tpm, ek)
	ekHash, err := nodetpm.SPKISHA256(ek.Public)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "EK SPKI SHA-256:  %s\n", ekHash)
	fmt.Fprintln(w, "  on AWS NitroTPM, compare with:")
	fmt.Fprintln(w, "  aws ec2 get-instance-tpm-ek-pub --instance-id <instance-id> --key-type rsa-2048 --key-format der \\")
	fmt.Fprintln(w, "    --query KeyValue --output text | base64 -d | sha256sum")
	st, err := nodeenroll.LoadState(stateDir)
	if err != nil {
		return err
	}
	if st == nil {
		fmt.Fprintln(w, "node key:         none (run `cilock node enroll`)")
		return nil
	}
	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](st.Key.Public)
	if err != nil {
		return fmt.Errorf("state %s: node key public area: %w", stateDir, err)
	}
	keyHash, err := nodetpm.SPKISHA256(*pub)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "node key SPKI SHA-256: %s\n", keyHash)
	if st.RegistrationGitoid == "" {
		fmt.Fprintln(w, "registration:     none (enroll did not complete)")
	} else {
		fmt.Fprintf(w, "registration:     %s\n", st.RegistrationGitoid)
		fmt.Fprintf(w, "tenant:           %s\n", st.TenantID)
	}
	return nil
}
