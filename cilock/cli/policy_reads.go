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

// `cilock policy releases` and `cilock policy bindings pushgate`: read back
// what `policy publish` and `policy bind` did. Both are read-only GraphQL
// queries on the same session `policy bind` uses.
//
// What they cannot see, and say so: a publish still waiting for its human's
// approval is not a release yet (the platform lists no pending approvals). A
// repository assignment made on Pushgate's Gates page lives in the Pushgate
// edge; `bindings pushgate` reads it there with the person's own login
// (docs/design/planned/pushgate-cli-assignment-readback.md §3) and says so when
// the gate cannot answer.

import (
	"context"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/spf13/cobra"
)

// Release status, from the platform's provenance record of the approval that
// created the release.
const (
	releaseStatusApproved   = "approved"
	releaseStatusUnattested = "no-approval-on-record"
)

// Binding state, as far as the binding row shows it. The platform's resolver
// also refuses an activated binding whose edges changed since activation; that
// tuple is not readable here, so "activated" is not "enforced".
const (
	bindingStateActivated    = "activated"
	bindingStateNotActivated = "not-activated"
	bindingStateNoRelease    = "no-release"
)

// Binding scope: product-wide, or scoped to the one repository.
const (
	bindingScopeProduct    = "product"
	bindingScopeRepository = "repository"
)

const pendingApprovalNote = "A publish still waiting for its approval is not listed: it becomes a release only when a person approves it."

const edgeAssignmentNote = "Pushgate's own assignment for this repository could not be read (%s); confirm it on the Gates page."

func releaseStatus(provenance string) string {
	if strings.HasPrefix(provenance, "approval:") || strings.HasPrefix(provenance, "ceremony:") {
		return releaseStatusApproved
	}
	return releaseStatusUnattested
}

func bindingState(r options.RepositoryBindingRow) string {
	switch {
	case r.ReleaseID == "":
		return bindingStateNoRelease
	case r.ActivatedAt == "":
		return bindingStateNotActivated
	default:
		return bindingStateActivated
	}
}

// bindingMode is the mode the gate judges: an unset mode is a binding written
// before modes existed, judged in block.
func bindingMode(r options.RepositoryBindingRow) string {
	if r.Mode == "" {
		return pushgateModeBlock
	}
	return r.Mode
}

// cell renders an untrusted platform value for a table cell.
func cell(s string) string {
	if s == "" {
		return "-"
	}
	return options.TerminalSafe(s)
}

// PolicyReleasesCmd is `cilock policy releases <definition>`.
func PolicyReleasesCmd() *cobra.Command {
	var (
		platformURL string
		asJSON      bool
	)
	cmd := &cobra.Command{
		Use:   "releases <definition>",
		Short: "List the published releases of a policy definition",
		Long: `releases lists every release published under the named PolicyDefinition,
newest first: id, tag, the policy's sha256, who published it, when, and its
status from the platform's record of the approval that created it.

policy_sha256 is the sha256 of the signed policy document, the value
` + "`cilock policy publish`" + ` reports. publish signs the document the platform
hydrated from your source, so it can differ from a sha256 of the source file.

` + pendingApprovalNote,
		Example: `  # Did judge-reviewed-push v4 publish?
  cilock policy releases judge-reviewed-push`,
		Args:          cobra.ExactArgs(1),
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, args []string) error {
			sess, err := resolvePolicySession(platformURL)
			if err != nil {
				return err
			}
			rows, total, err := sess.policyClient().ListPolicyReleases(cmdContext(cmd), args[0])
			if err != nil {
				return err
			}
			if asJSON {
				return writePolicyReleasesJSON(cmd.OutOrStdout(), args[0], rows, total)
			}
			writePolicyReleasesText(cmd.OutOrStdout(), args[0], rows, total)
			return nil
		},
	}
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default: the logged-in platform)")
	cmd.Flags().BoolVar(&asJSON, jsonFlag, false, jsonFlagUsage)
	return cmd
}

type policyReleaseJSON struct {
	ID           string `json:"id"`
	Tag          string `json:"tag"`
	PolicySHA256 string `json:"policy_sha256"`
	Gitoid       string `json:"gitoid"`
	PayloadType  string `json:"payload_type"`
	Publisher    string `json:"publisher"`
	CreatedAt    string `json:"created_at"`
	Status       string `json:"status"`
	Provenance   string `json:"provenance"`
}

type policyReleasesJSON struct {
	Definition string              `json:"definition"`
	Total      int                 `json:"total"`
	Truncated  bool                `json:"truncated"`
	Releases   []policyReleaseJSON `json:"releases"`
}

func writePolicyReleasesJSON(out io.Writer, definition string, rows []options.PolicyReleaseRow, total int) error {
	doc := policyReleasesJSON{Definition: definition, Total: total, Truncated: total > len(rows), Releases: []policyReleaseJSON{}}
	for _, r := range rows {
		doc.Releases = append(doc.Releases, policyReleaseJSON{
			ID: r.ID, Tag: r.Tag, PolicySHA256: r.PolicySHA256, Gitoid: r.Gitoid, PayloadType: r.PayloadType,
			Publisher: r.Publisher, CreatedAt: r.CreatedAt, Status: releaseStatus(r.Provenance), Provenance: r.Provenance,
		})
	}
	return writeJSON(out, doc)
}

func writePolicyReleasesText(out io.Writer, definition string, rows []options.PolicyReleaseRow, total int) {
	if len(rows) == 0 {
		_, _ = fmt.Fprintf(out, "No releases published under %s.\n%s\n", cell(definition), pendingApprovalNote)
		return
	}
	_, _ = fmt.Fprintf(out, "Releases of %s (%d, newest first):\n\n", cell(definition), total)
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tTAG\tPOLICY_SHA256\tPUBLISHER\tCREATED\tSTATUS")
	for _, r := range rows {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", cell(r.ID), cell(r.Tag), cell(r.PolicySHA256),
			cell(r.Publisher), cell(r.CreatedAt), releaseStatus(r.Provenance))
	}
	_ = tw.Flush()
	if total > len(rows) {
		_, _ = fmt.Fprintf(out, "\nShowing the newest %d of %d.\n", len(rows), total)
	}
	_, _ = fmt.Fprintf(out, "\n%s\n", pendingApprovalNote)
}

// PolicyBindingsCmd is `cilock policy bindings`; its one subcommand reads a
// repository's bindings.
func PolicyBindingsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "bindings",
		Short: "Read back policy bindings",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(policyBindingsPushgateCmd())
	return cmd
}

func policyBindingsPushgateCmd() *cobra.Command {
	var (
		repo        string
		platformURL string
		asJSON      bool
	)
	cmd := &cobra.Command{
		Use:   pushgateCommandName,
		Short: "List the platform policy bindings that apply to a repository",
		Long: `pushgate lists the platform PolicyBindings that apply to one repository:
the ones scoped to it and the product-wide ones on a product that contains it.
For each: the binding, the release it names (id, definition, tag), the mode
the gate judges it in, whether a person activated it, and when.

A binding no person activated is not enforced at the gate. An activated one is
enforced while it still names what was activated; that last check is the
platform's and is not shown here.

Then Pushgate's own assignment of the repository, read from the gate with
your cilock login: each release with its mode, the presets with theirs, and the
generation. If the gate cannot answer, it says why.`,
		Example:       `  cilock policy bindings pushgate --repo github.com/testifysec/judge`,
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !bindPushgateRepoRe.MatchString(repo) {
				return fmt.Errorf("--repo must be an exact lowercase github.com/<owner>/<name> route")
			}
			sess, err := resolvePolicySession(platformURL)
			if err != nil {
				return err
			}
			rows, total, err := sess.policyClient().ListRepositoryBindings(cmdContext(cmd), repo)
			if err != nil {
				return err
			}
			edge := readEdgeAssignment(cmdContext(cmd), sess, repo)
			if asJSON {
				return writeRepositoryBindingsJSON(cmd.OutOrStdout(), repo, rows, total, edge)
			}
			writeRepositoryBindingsText(cmd.OutOrStdout(), repo, rows, total, edge)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&repo, "repo", "", "Repository route, e.g. github.com/owner/name (required)")
	f.StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default: the logged-in platform)")
	f.BoolVar(&asJSON, jsonFlag, false, jsonFlagUsage)
	_ = cmd.MarkFlagRequired("repo")
	return cmd
}

type repositoryBindingJSON struct {
	BindingID   string `json:"binding_id"`
	ReleaseID   string `json:"release_id"`
	Definition  string `json:"definition"`
	Tag         string `json:"tag"`
	Mode        string `json:"mode"`
	ModeSet     bool   `json:"mode_set"`
	State       string `json:"state"`
	Scope       string `json:"scope"`
	ProductID   string `json:"product_id"`
	ProductName string `json:"product_name"`
	CreatedAt   string `json:"created_at"`
	ActivatedAt string `json:"activated_at"`
}

type repositoryBindingsJSON struct {
	Repository string                  `json:"repository"`
	Total      int                     `json:"total"`
	Truncated  bool                    `json:"truncated"`
	Bindings   []repositoryBindingJSON `json:"bindings"`
	// EdgeAssignmentsRead is true when the gate answered; EdgeAssignment is
	// then its answer, and EdgeAssignmentError says why it is absent.
	EdgeAssignmentsRead bool            `json:"edge_assignments_read"`
	EdgeAssignment      *gateAssignment `json:"edge_assignment,omitempty"`
	EdgeAssignmentError string          `json:"edge_assignment_error,omitempty"`
}

// edgeRead is the gate's answer for one repository, or why there is none.
type edgeRead struct {
	assignment *gateAssignment
	err        error
}

func readEdgeAssignment(ctx context.Context, sess *policySession, repo string) edgeRead {
	a, err := readGateAssignment(ctx, sess.platformURL, repo, sess.cred.Token)
	return edgeRead{assignment: a, err: err}
}

func bindingScope(r options.RepositoryBindingRow) string {
	if r.RepositoryURL == "" {
		return bindingScopeProduct
	}
	return bindingScopeRepository
}

func writeRepositoryBindingsJSON(out io.Writer, repo string, rows []options.RepositoryBindingRow, total int, edge edgeRead) error {
	doc := repositoryBindingsJSON{Repository: repo, Total: total, Truncated: total > len(rows), Bindings: []repositoryBindingJSON{}}
	if edge.err != nil {
		doc.EdgeAssignmentError = edge.err.Error()
	} else {
		// A release list the gate cannot read is not a full read.
		doc.EdgeAssignmentsRead, doc.EdgeAssignment = !edge.assignment.ReleasesUnreadable, edge.assignment
	}
	for _, r := range rows {
		doc.Bindings = append(doc.Bindings, repositoryBindingJSON{
			BindingID: r.ID, ReleaseID: r.ReleaseID, Definition: r.Definition, Tag: r.ReleaseTag,
			Mode: bindingMode(r), ModeSet: r.Mode != "", State: bindingState(r), Scope: bindingScope(r),
			ProductID: r.ProductID, ProductName: r.ProductName, CreatedAt: r.CreatedAt, ActivatedAt: r.ActivatedAt,
		})
	}
	return writeJSON(out, doc)
}

func writeRepositoryBindingsText(out io.Writer, repo string, rows []options.RepositoryBindingRow, total int, edge edgeRead) {
	defer writeEdgeAssignmentText(out, edge)
	if len(rows) == 0 {
		_, _ = fmt.Fprintf(out, "No platform policy bindings apply to %s.\n", repo)
		return
	}
	_, _ = fmt.Fprintf(out, "Platform policy bindings that apply to %s (%d, newest first):\n\n", repo, total)
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "BINDING\tRELEASE\tDEFINITION\tTAG\tMODE\tSTATE\tSCOPE\tACTIVATED")
	for _, r := range rows {
		mode := bindingMode(r)
		if r.Mode == "" {
			mode += " (unset)"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", cell(r.ID), cell(r.ReleaseID), cell(r.Definition),
			cell(r.ReleaseTag), mode, bindingState(r), bindingScope(r), cell(r.ActivatedAt))
	}
	_ = tw.Flush()
	if total > len(rows) {
		_, _ = fmt.Fprintf(out, "\nShowing the newest %d of %d.\n", len(rows), total)
	}
}

func writeEdgeAssignmentText(out io.Writer, edge edgeRead) {
	if edge.err != nil {
		_, _ = fmt.Fprintf(out, "\n"+edgeAssignmentNote+"\n", cell(edge.err.Error()))
		return
	}
	a := edge.assignment
	_, _ = fmt.Fprintf(out, "\nPushgate assignment of %s (generation %d, read %s):\n\n", cell(a.ConnectionID), a.Generation, cell(a.ReadAt))
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "KIND\tID\tDEFINITION\tMODE")
	if a.ReleasesUnreadable {
		_, _ = fmt.Fprintln(tw, "release\t(the gate cannot read this repository's release list; it refuses every push)\t-\t-")
	}
	for _, r := range a.Releases {
		_, _ = fmt.Fprintf(tw, "release\t%s\t%s\t%s\n", cell(r.ReleaseID), cell(r.DefinitionID), cell(r.Mode))
	}
	for _, p := range a.Presets {
		_, _ = fmt.Fprintf(tw, "preset\t%s\t-\t%s\n", cell(p), cell(a.PresetModes[p]))
	}
	_ = tw.Flush()
}
