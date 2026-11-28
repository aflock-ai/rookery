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

// `cilock policy assignments --repo <route>`: what Pushgate enforces on a
// repository right now, read with the person's own login
// (docs/design/planned/cilock-policy-bind-ux.md, section C). It changes
// nothing and it opens nothing. It answers the question a bind leaves open
// when it was run with --wait=false, and the one a person has before they
// bind: which releases are on, and in which mode.

import (
	"context"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/spf13/cobra"
)

// releaseLabelsFor looks up the definition name and tag of releases on the
// platform with the session's login. Best effort, display only: any failure
// is an empty answer and every release then shows by id alone. A var so
// command tests need no platform.
var releaseLabelsFor = func(ctx context.Context, sess *policySession, ids []string) map[string]gateReleaseLabel {
	found, err := sess.policyClient().ReleaseLabels(ctx, ids)
	if err != nil {
		return nil
	}
	out := make(map[string]gateReleaseLabel, len(found))
	for id, l := range found {
		out[id] = gateReleaseLabel{Definition: l.Definition, Tag: l.Tag}
	}
	return out
}

// PolicyAssignmentsCmd is `cilock policy assignments`.
func PolicyAssignmentsCmd() *cobra.Command {
	var (
		repo        string
		platformURL string
		asJSON      bool
	)
	cmd := &cobra.Command{
		Use:   "assignments",
		Short: "Read which releases Pushgate enforces on a repository, and in what mode",
		Long: `assignments reads one repository's assignment from Pushgate with your own
cilock login: the generation, each release assigned with its mode (and the
definition name and tag, when the platform can tell them), and the built-in
presets with theirs.

It is read-only. It changes nothing, opens no browser and needs no approval.
It is the gate's row, the same one --wait on ` + "`cilock policy bind pushgate`" + ` confirms
against; ` + "`cilock policy bindings pushgate`" + ` shows the platform's product bindings
beside it.

Exit 0: the gate answered. Exit 2: it could not be read (no login, the gate is
not reachable, or it refused your login; run ` + "`cilock login`" + ` again if the login
predates pushgate:policy-read).`,
		Example:       `  cilock policy assignments --repo github.com/testifysec/judge`,
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !bindPushgateRepoRe.MatchString(repo) {
				return usageError{fmt.Errorf("--repo must be an exact lowercase github.com/<owner>/<name> route")}
			}
			sess, err := resolvePolicySession(platformURL)
			if err != nil {
				return withExit(waitExitUnknown, err)
			}
			ctx := cmdContext(cmd)
			a, err := readGateAssignment(ctx, sess.platformURL, repo, sess.cred.Token)
			if err != nil {
				return err
			}
			labels := releaseLabelsFor(ctx, sess, releaseIDs(a.Releases))
			if asJSON {
				if err := writeAssignmentsJSON(cmd.OutOrStdout(), a, labels); err != nil {
					return err
				}
			} else {
				writeAssignmentsText(cmd.OutOrStdout(), a, labels)
			}
			if a.ReleasesUnreadable {
				return assignmentUnknown("the gate cannot read this repository's release list; it refuses every push until that is repaired")
			}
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

func writeAssignmentsText(out io.Writer, a *gateAssignment, labels map[string]gateReleaseLabel) {
	_, _ = fmt.Fprintf(out, "Pushgate assignment of %s (generation %d, read %s):\n", cell(a.ConnectionID), a.Generation, cell(a.ReadAt))
	if a.ReleasesUnreadable {
		_, _ = fmt.Fprintln(out, "\nThe gate cannot read this repository's release list.")
	} else if len(a.Releases) == 0 {
		_, _ = fmt.Fprintln(out, "\nNo release is assigned.")
	} else {
		_, _ = fmt.Fprintln(out)
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "RELEASE\tPOLICY\tTAG\tMODE")
		for _, r := range sortedReleases(a.Releases) {
			def, tag := labelCells(labels, r.ReleaseID)
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", cell(r.ReleaseID), def, tag, cell(r.Mode))
		}
		_ = tw.Flush()
	}
	if len(a.Presets) > 0 {
		_, _ = fmt.Fprintln(out)
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "PRESET\tMODE")
		for _, p := range a.Presets {
			_, _ = fmt.Fprintf(tw, "%s\t%s\n", cell(p), cell(a.PresetModes[p]))
		}
		_ = tw.Flush()
	}
}

type assignmentReleaseJSON struct {
	ReleaseID    string `json:"release_id"`
	DefinitionID string `json:"definition_id"`
	Definition   string `json:"definition"`
	Tag          string `json:"tag"`
	Mode         string `json:"mode"`
}

type assignmentPresetJSON struct {
	ID   string `json:"id"`
	Mode string `json:"mode"`
}

type assignmentsJSON struct {
	Repository         string                  `json:"repository"`
	Generation         int64                   `json:"generation"`
	ReadAt             string                  `json:"read_at"`
	ReleasesUnreadable bool                    `json:"releases_unreadable"`
	Releases           []assignmentReleaseJSON `json:"releases"`
	Presets            []assignmentPresetJSON  `json:"presets"`
}

func writeAssignmentsJSON(out io.Writer, a *gateAssignment, labels map[string]gateReleaseLabel) error {
	doc := assignmentsJSON{
		Repository: a.ConnectionID, Generation: a.Generation, ReadAt: a.ReadAt, ReleasesUnreadable: a.ReleasesUnreadable,
		Releases: []assignmentReleaseJSON{}, Presets: []assignmentPresetJSON{},
	}
	for _, r := range sortedReleases(a.Releases) {
		l := labels[r.ReleaseID]
		doc.Releases = append(doc.Releases, assignmentReleaseJSON{
			ReleaseID: r.ReleaseID, DefinitionID: r.DefinitionID, Definition: l.Definition, Tag: l.Tag, Mode: r.Mode,
		})
	}
	for _, p := range a.Presets {
		doc.Presets = append(doc.Presets, assignmentPresetJSON{ID: p, Mode: a.PresetModes[p]})
	}
	return writeJSON(out, doc)
}
