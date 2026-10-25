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
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/nodeshim"
	"github.com/spf13/cobra"
)

// nodeCmd is the experimental ALPS 2 Mac group: only the shim the box's
// launchd job runs (macos-es-observer.md section 13.3) so far.
func nodeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:    "node",
		Short:  "EXPERIMENTAL: the ALPS 2 Mac launch boundary",
		Hidden: true,
	}
	cmd.AddCommand(nodeShimCmd())
	return cmd
}

// nodeShimCmd is the box's shim. Without --resume-fd it connects to the
// node and re-execs itself under sandbox-exec; with it, it is that re-exec:
// it measures the agent, handshakes on the inherited connection and execs
// the agent only on go.
func nodeShimCmd() *cobra.Command {
	var instance string
	resumeFD := -1
	cmd := &cobra.Command{
		Use:    "shim",
		Short:  "EXPERIMENTAL: the com.testifysec.cilock-agent job's entry point (not for direct use)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			s, err := nodeshim.New(instance, cilockd.DarwinServiceUser)
			if err != nil {
				return err
			}
			if resumeFD >= 0 {
				return s.Resume(resumeFD)
			}
			return s.Enter()
		},
	}
	cmd.Flags().StringVar(&instance, "instance", "", "the agent user")
	cmd.Flags().IntVar(&resumeFD, "resume-fd", -1, "the node connection, inherited across sandbox-exec")
	_ = cmd.MarkFlagRequired("instance")
	return cmd
}
