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
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/spf13/cobra"
)

// `cilock policy bind pushgate`: hand a repository assignment to its human.
//
// Turning a release on for a repository is the human's act (the Pushgate
// contract, "Activation actor"): a tenant owner or admin reviews the exact
// before/after change and completes a fresh platform approval bound to it.
// This command prepares that review and opens it. It never calls a mutation
// and never carries a credential in the link. It reports the assignment done
// only with --wait, and only from the gate's own row read with the person's
// login (policy_assignment_read.go,
// docs/design/planned/pushgate-cli-assignment-readback.md).

var (
	bindPushgateReleaseRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// The connection id the Gates page links by: an exact, lowercase GitHub
	// route, the same form the platform binds repository evaluation to.
	bindPushgateRepoRe = regexp.MustCompile(`^github\.com/[a-z0-9][a-z0-9-]*/[a-z0-9_.-]+$`)
)

// pushgateCommandName is the command word both Pushgate domains use, and the
// remote name `cilock pushgate status` looks for first.
const pushgateCommandName = "pushgate"

// openReviewURL opens the review page; a var so tests never launch a browser.
var openReviewURL = auth.OpenURL

type bindPushgateOpts struct {
	release     string
	repo        string
	mode        string
	reason      string
	platformURL string
	json        bool
	wait        bool
	timeout     time.Duration
}

// PolicyBindPushgateCmd is `cilock policy bind pushgate`.
func PolicyBindPushgateCmd() *cobra.Command {
	var o bindPushgateOpts
	cmd := &cobra.Command{
		Use:   pushgateCommandName,
		Short: "Open the Pushgate review that turns a published release on for a repository",
		Long: `pushgate prepares a repository assignment and opens its review on Pushgate.

It prints the exact change and a link to the Gates page with the assign sheet
open for this release on this repository. The ONLY act that changes anything is
the human's: a tenant owner or admin picks the mode, gives the reason, presses
Sign and apply, and completes the fresh platform approval bound to that exact
change. An agent may run this command; it cannot complete the assignment.

Without --wait it does not report the assignment done. With --wait it reads the
repository's assignment from Pushgate with your own cilock login: if the release
is already on in that mode it says so and opens nothing; otherwise it opens the
review and reads every 5s. Exit 0: the gate shows the release in the mode.
Exit 1: the deadline passed without seeing it. Exit 2: the outcome is unknown
(no login, the gate cannot be read, or it stopped admitting your login).`,
		Example: `  # Turn judge-push-gate v1 on for testifysec/judge, Warn first
  cilock policy bind pushgate --release 11111111-1111-4111-8111-111111111111 \
    --repo github.com/testifysec/judge --mode warn --reason "one-day side by side" --wait`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runBindPushgate(cmdContext(cmd), cmd.OutOrStdout(), o)
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.release, "release", "", "Exact PolicyRelease id to assign (required)")
	f.StringVar(&o.repo, "repo", "", "Repository route, e.g. github.com/owner/name (required)")
	f.StringVar(&o.mode, "mode", "warn", "Mode the human should choose in the review: warn or block")
	f.StringVar(&o.reason, "reason", "", "Reason to give in the review (shown to the human; they type the final one)")
	f.BoolVar(&o.json, jsonFlag, false, jsonFlagUsage+" (applied is always false: only the human's approval applies it)")
	f.StringVar(&o.platformURL, "platform-url", "", "Platform whose discovery names the Pushgate origin (default: selected login)")
	f.BoolVar(&o.wait, "wait", false, "Read the assignment back from Pushgate with your login until the release is on in --mode")
	f.DurationVar(&o.timeout, "timeout", 15*time.Minute, "With --wait: how long to wait for the assignment")
	_ = cmd.MarkFlagRequired("release")
	_ = cmd.MarkFlagRequired("repo")
	return cmd
}

// assignReviewURL builds the Gates deep link. Every value goes through
// url.Values; the origin is the discovered one, already checked to be a bare
// secure origin.
func assignReviewURL(origin, release, repo string) string {
	q := url.Values{}
	q.Set("view", "policies")
	q.Set("assign", release)
	if repo != "" {
		q.Set("repo", repo)
	}
	return origin + "/gates?" + q.Encode()
}

func validateBindPushgate(o bindPushgateOpts) error {
	if !bindPushgateReleaseRe.MatchString(o.release) {
		return errors.New("--release must be an exact lowercase release UUID; a name, tag or latest never selects a release")
	}
	if !bindPushgateRepoRe.MatchString(o.repo) {
		return errors.New("--repo must be an exact lowercase github.com/<owner>/<name> route")
	}
	if o.mode != "warn" && o.mode != "block" {
		return errors.New("--mode must be warn or block")
	}
	if len(o.reason) > 1000 {
		return errors.New("--reason is longer than the review accepts (1000 characters)")
	}
	if o.wait && o.json {
		return errors.New("--wait does not combine with --json; its exit code is the result")
	}
	if o.wait && o.timeout <= 0 {
		return errors.New("--timeout must be positive")
	}
	return nil
}

func runBindPushgate(ctx context.Context, out io.Writer, o bindPushgateOpts) error {
	if err := validateBindPushgate(o); err != nil {
		return err
	}
	platformURL := o.platformURL
	if platformURL == "" {
		platformURL = auth.ActivePlatformURL()
	}
	if platformURL == "" {
		platformURL = platformconfig.DefaultPlatformURL
	}
	if err := platformconfig.RequireSecurePlatformURL(platformURL); err != nil {
		return errors.New("invalid selected platform URL")
	}
	origin := publishNextStepPushgateOrigin(platformURL)
	if origin == "" {
		err := errors.New("the platform does not advertise a Pushgate origin; nothing to open")
		if o.wait {
			return unknownOutcome(err)
		}
		return err
	}
	review := assignReviewURL(origin, o.release, o.repo)
	if o.wait {
		return runBindPushgateWait(ctx, out, o, platformURL, origin, review)
	}
	if o.json {
		return writeBindPushgateJSON(out, o, review, openReviewURL(review))
	}
	printBindPushgateReview(out, o, review)
	_, _ = fmt.Fprintln(out, "Nothing has changed yet. Pass --wait to have this command read the result back from Pushgate.")
	return nil
}

func printBindPushgateReview(out io.Writer, o bindPushgateOpts, review string) {
	_, _ = fmt.Fprintf(out, "Repository assignment for your human to review and apply:\n")
	_, _ = fmt.Fprintf(out, "  repository: %s\n  release:    %s\n  mode:       %s\n", o.repo, o.release, o.mode)
	if r := strings.TrimSpace(o.reason); r != "" {
		_, _ = fmt.Fprintf(out, "  reason:     %s\n", r)
	}
	_, _ = fmt.Fprintf(out, "\nOpen: %s\n", review)
	if openReviewURL(review) {
		_, _ = fmt.Fprintln(out, "(opened in your browser)")
	}
	_, _ = fmt.Fprintf(out, "\nIn the sheet: choose %s, enter the reason, press Sign and apply, and complete the approval.\n", strings.ToUpper(o.mode[:1])+o.mode[1:])
}

// runBindPushgateWait is --wait. The person's login is resolved before
// anything opens: without one the result could never be confirmed.
func runBindPushgateWait(ctx context.Context, out io.Writer, o bindPushgateOpts, platformURL, origin, review string) error {
	sess, err := resolvePolicySession(platformURL)
	if err != nil {
		return withExit(waitExitUnknown, fmt.Errorf("--wait needs your cilock login to read the result: %w", err))
	}
	return waitForAssignment(ctx, out, o.release, o.mode, assignmentWait{
		// The origin discovered once, for the review and every read.
		read:     newGateAssignmentReader(origin, o.repo, sess.cred.Token, http.DefaultClient).read,
		open:     func() { printBindPushgateReview(out, o, review) },
		interval: assignmentWaitInterval,
		timeout:  o.timeout,
		now:      time.Now,
		sleep:    sleepCtx,
	})
}
