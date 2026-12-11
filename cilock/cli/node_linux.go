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

//go:build linux

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/aflock-ai/rookery/cilock/internal/actionsjson"
	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/spf13/cobra"
)

// nodeCmd is the experimental ALPS 2 Linux launcher group
// (docs/design/planned/alps2-linux-v5.md §5).
func nodeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:    "node",
		Short:  "EXPERIMENTAL: the ALPS 2 Linux launch boundary (systemd template unit and polkit rule)",
		Hidden: true,
	}
	cmd.AddCommand(
		nodeHostCmd("install", "Install the accounts, the cilock-agent@.service template and the polkit rule (root)", nodeinstall.Install),
		nodeUninstallCmd(),
		nodeEnableAgentCmd(),
		nodeDoctorCmd(),
		nodeSetupCmd(),
		nodeEgressProxyCmd(),
		nodeServeCmd(),
		nodeRunnerServeCmd(),
		nodeShimCmd(),
		nodeBoxStepCmd(),
		nodeModFillCmd(),
	)
	return cmd
}

// nodeEnableAgentCmd writes the drop-in that lets the node launch
// cilock-agent@<user>.service as a dedicated account in its workspace
// (nodeinstall.EnableAgent: root, uid >= 1000, no privileged group, a
// workspace only that account can write).
func nodeEnableAgentCmd() *cobra.Command {
	var spec nodeunit.AgentSpec
	cmd := &cobra.Command{
		Use:   "enable-agent",
		Short: "Let the node launch an agent as a dedicated account in its workspace (root)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := nodeinstall.DefaultHost()
			if err != nil {
				return err
			}
			if err = nodeinstall.EnableAgent(h, spec); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "cilock node enable-agent: %s may be launched in %s\n", spec.User, spec.Workspace)
			return err
		},
	}
	cmd.Flags().StringVar(&spec.User, "user", "", "the dedicated agent account (uid >= 1000)")
	cmd.Flags().StringVar(&spec.Workspace, "workspace", "", "the agent's workspace, an existing directory only it can write")
	_ = cmd.MarkFlagRequired("user")
	_ = cmd.MarkFlagRequired("workspace")
	return cmd
}

// errDoctorFailed is the exit for a doctor run with a failed check; the
// checks themselves are already printed.
var errDoctorFailed = errors.New("cilock node doctor: this host cannot carry the boundary as installed")

// nodeDoctorCmd reports whether this host can carry the boundary. It never
// writes; as root it also probes polkit as cilockd.
func nodeDoctorCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check this host can carry the ALPS 2 boundary (read only; root also probes polkit)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := nodeinstall.DefaultHost()
			if err != nil {
				return err
			}
			return writeDoctor(cmd.OutOrStdout(), nodeinstall.Doctor(h), asJSON)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the checks as one JSON array")
	return cmd
}

// writeDoctor prints the checks and returns errDoctorFailed when any failed.
// A warn or skip does not fail the run.
func writeDoctor(w io.Writer, checks []nodeinstall.Check, asJSON bool) error {
	failed := false
	for _, c := range checks {
		failed = failed || c.Status == "fail"
	}
	if asJSON {
		enc := json.NewEncoder(actionsjson.NewWriter(w))
		enc.SetIndent("", "  ")
		if err := enc.Encode(checks); err != nil {
			return err
		}
	} else {
		for _, c := range checks {
			if _, err := fmt.Fprintf(w, "%-5s %-24s %s\n", c.Status, c.Name, c.Detail); err != nil {
				return err
			}
		}
	}
	if failed {
		return errDoctorFailed
	}
	return nil
}

func nodeHostCmd(use, short string, act func(nodeinstall.Host) error) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := nodeinstall.DefaultHost()
			if err != nil {
				return err
			}
			if err = act(h); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "cilock node %s: done\n", use)
			return err
		},
	}
}
