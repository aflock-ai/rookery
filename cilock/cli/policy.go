// Copyright 2025 The Aflock Authors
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
	"github.com/spf13/cobra"
)

func PolicyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:               "policy",
		Short:             "Manage and validate Witness policies",
		Long:              "Commands for managing Witness policies, including validation and schema verification",
		DisableAutoGenTag: true,
	}

	cmd.AddCommand(PolicyGuideCmd())
	cmd.AddCommand(PolicyTemplateCmd())
	cmd.AddCommand(PolicyInputCmd())
	cmd.AddCommand(PolicyProveCmd())
	cmd.AddCommand(PolicyValidateCmd())
	cmd.AddCommand(PolicyDraftCmd())
	cmd.AddCommand(PolicyFromBundlesCmd())
	cmd.AddCommand(PolicyFromCommitCmd())
	cmd.AddCommand(PolicyPushCmd())
	cmd.AddCommand(PolicyPublishCmd())
	cmd.AddCommand(PolicyBindCmd())
	cmd.AddCommand(PolicyReleasesCmd())
	cmd.AddCommand(PolicyBindingsCmd())
	cmd.AddCommand(PolicyAssignmentsCmd())
	return cmd
}
