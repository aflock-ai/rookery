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
// and never carries a credential in the link. It then waits, and reports the
// assignment done only from the gate's own row read with the person's login
// (policy_assignment_read.go,
// docs/design/planned/pushgate-cli-assignment-readback.md). Waiting is the
// default (docs/design/planned/cilock-policy-bind-ux.md); --wait=false hands
// the review off without confirming.

var (
	bindPushgateReleaseRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// The connection id the Gates page links by: an exact, lowercase GitHub
	// route, the same form the platform binds repository evaluation to.
	bindPushgateRepoRe = regexp.MustCompile(`^github\.com/[a-z0-9][a-z0-9-]*/[a-z0-9_.-]+$`)
)

// pushgateCommandName is the command word both Pushgate domains use, and the
// remote name `cilock pushgate status` looks for first.
const pushgateCommandName = "pushgate"

// The two modes a gate judges an assigned release in.
const (
	pushgateModeWarn  = "warn"
	pushgateModeBlock = "block"
)

// openReviewURL opens the review page; a var so tests never launch a browser.
var openReviewURL = auth.OpenURL

// gateReadClient carries the person's login to the gate's own origin; a var so
// a test can trust its stand-in gate's certificate. Its redirect policy is
// replaced by newGateAssignmentReader.
var gateReadClient = http.DefaultClient

type bindPushgateOpts struct {
	release     string
	repo        string
	mode        string
	reason      string
	replaces    string
	platformURL string
	json        bool
	wait        bool
	// waitImplicit is true when --wait was not typed: the wait is the
	// default, not a request, so a missing login hands the review off and
	// exits 2 instead of refusing before anything opens.
	waitImplicit bool
	timeout      time.Duration
}

// PolicyBindPushgateCmd is `cilock policy bind pushgate`.
func PolicyBindPushgateCmd() *cobra.Command {
	var o bindPushgateOpts
	cmd := &cobra.Command{
		Use:   pushgateCommandName,
		Short: "Open the Pushgate review that turns a published release on for a repository",
		Long: `pushgate prepares a repository assignment, opens its review on Pushgate and
waits for the result.

It prints the exact change and a link to the Gates page with the assign sheet
open for this release on this repository. The ONLY act that changes anything is
the human's: a tenant owner or admin picks the mode, gives the reason, presses
Sign and apply, and completes the fresh platform approval bound to that exact
change. An agent may run this command; it cannot complete the assignment.

It then reads the repository's assignment from Pushgate with your own cilock
login every 5s: if the release is already on in that mode it says so and opens
nothing; otherwise it opens the review and waits. When the gate shows the
change it prints the generation that recorded it, every release now assigned
with its mode, and each release taken off.

--replaces <release> names the release this one takes the place of. The change
is done only when the new release is on in the mode and that one is off; a
review that only adds the new release leaves the old one on, and the command
keeps waiting and says so.

Exit 0: the gate shows the change. Exit 1: the deadline passed without seeing
it. Exit 2: the outcome is unknown (no login, the gate cannot be read, or it
stopped admitting your login). The command cannot see a refusal on the page: a
review that is refused or closed ends as exit 1 at the deadline.

--wait=false hands the review off without waiting or confirming; that is the
form for a shell with no login of yours, and it exits 0 having changed nothing.`,
		Example: `  # Turn judge-push-gate v1 on for testifysec/judge, Warn first
  cilock policy bind pushgate --release 11111111-1111-4111-8111-111111111111 \
    --repo github.com/testifysec/judge --mode warn --reason "one-day side by side"

  # Swap v1 for v2 and wait until v2 is on and v1 is off
  cilock policy bind pushgate --release 22222222-2222-4222-8222-222222222222 \
    --replaces 11111111-1111-4111-8111-111111111111 \
    --repo github.com/testifysec/judge --mode warn --reason "v2 fixes the argv pin"

  # Print the review and exit without waiting
  cilock policy bind pushgate --release 11111111-1111-4111-8111-111111111111 \
    --repo github.com/testifysec/judge --wait=false`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			o.waitImplicit = !cmd.Flags().Changed("wait")
			if cmd.Flags().Changed("replaces") && o.replaces == "" {
				return usageError{errors.New("--replaces is empty; pass the exact release id it replaces, or drop the flag")}
			}
			if o.json && o.waitImplicit {
				// --json is the machine hand-off; it never waited.
				o.wait = false
			}
			return runBindPushgate(cmdContext(cmd), cmd.OutOrStdout(), o)
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.release, "release", "", "Exact PolicyRelease id to assign (required)")
	f.StringVar(&o.repo, "repo", "", "Repository route, e.g. github.com/owner/name (required)")
	f.StringVar(&o.mode, "mode", "warn", "Mode the human should choose in the review: warn or block")
	f.StringVar(&o.reason, "reason", "", "Reason to give in the review (shown to the human; they type the final one)")
	f.StringVar(&o.replaces, "replaces", "", "Exact release id this release takes the place of; the change is done only when it is off the repository")
	f.BoolVar(&o.json, jsonFlag, false, jsonFlagUsage+" (applied is always false: only the human's approval applies it)")
	f.StringVar(&o.platformURL, "platform-url", "", "Platform whose discovery names the Pushgate origin (default: selected login)")
	f.BoolVar(&o.wait, "wait", true, "Wait, reading the assignment back from Pushgate with your login, until the change shows (--wait=false hands off without confirming)")
	f.DurationVar(&o.timeout, "timeout", 15*time.Minute, "How long to wait for the assignment")
	_ = cmd.MarkFlagRequired("release")
	_ = cmd.MarkFlagRequired("repo")
	return cmd
}

// assignReviewURL builds the Gates deep link. Every value goes through
// url.Values; the origin is the discovered one, already checked to be a bare
// secure origin.
func assignReviewURL(origin, release, repo string) string {
	return assignReviewURLReplacing(origin, release, repo, "")
}

// assignReviewURLReplacing adds the release the change takes off. The page
// treats it as a hint to preselect, never as authority: the sealed change is
// built from the repository's live row and shown to the person in full.
func assignReviewURLReplacing(origin, release, repo, replaces string) string {
	q := url.Values{}
	q.Set("view", "policies")
	q.Set("assign", release)
	if repo != "" {
		q.Set("repo", repo)
	}
	if replaces != "" {
		q.Set("replaces", replaces)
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
	if o.mode != pushgateModeWarn && o.mode != pushgateModeBlock {
		return errors.New("--mode must be warn or block")
	}
	if len(o.reason) > 1000 {
		return errors.New("--reason is longer than the review accepts (1000 characters)")
	}
	if o.replaces != "" {
		if !bindPushgateReleaseRe.MatchString(o.replaces) {
			return errors.New("--replaces must be an exact lowercase release UUID; a name, tag or latest never selects a release")
		}
		if o.replaces == o.release {
			return errors.New("--replaces names the release being assigned; it must be a different one")
		}
		if o.json {
			return errors.New("--replaces does not combine with --json; the JSON hand-off has no field for it")
		}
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
	review := assignReviewURLReplacing(origin, o.release, o.repo, o.replaces)
	if o.replaces != "" && !o.wait {
		// The wait checks the repository before it opens anything; the
		// hand-off must too, or a typo in --replaces sends a person to a
		// review that only adds the new release to the wrong repository.
		if stop, err := checkReplaceHandoff(ctx, out, o, platformURL, origin); stop {
			return err
		}
	}
	if o.wait {
		return runBindPushgateWait(ctx, out, o, platformURL, origin, review)
	}
	if o.json {
		return writeBindPushgateJSON(out, o, review, openReviewURL(review))
	}
	printBindPushgateReview(out, o, review)
	_, _ = fmt.Fprintf(out, "Nothing has changed yet, and without --wait this command will not check. Leave --wait=false off to have it read the result back, or look later with: cilock policy assignments --repo %s\n", o.repo)
	return nil
}

// checkReplaceHandoff reads the repository once with the person's login and
// runs the same start check the wait runs. Without a login it cannot, so a
// replacement hand-off opens nothing and exits 2: a review for a swap nobody
// checked is not worth a person's approval.
func checkReplaceHandoff(ctx context.Context, out io.Writer, o bindPushgateOpts, platformURL, origin string) (bool, error) {
	sess, err := resolvePolicySession(platformURL)
	if err != nil {
		return true, withExit(waitExitUnknown, fmt.Errorf("--replaces checks the repository before it opens a review, and needs your cilock login to do it: %w", err))
	}
	readCtx, cancel := context.WithTimeout(ctx, assignmentReadTimeout)
	defer cancel()
	first, err := newGateAssignmentReader(origin, o.repo, sess.cred.Token, gateReadClient).read(readCtx)
	if err != nil {
		return true, err
	}
	if first.ReleasesUnreadable {
		// Neither release can be found in a list the gate cannot read, so
		// "nothing to replace" would be a guess; the wait refuses the same way.
		return true, unknownOutcome(errors.New("the gate cannot read this repository's release list"))
	}
	return checkChangeStart(out, assignmentChange{release: o.release, mode: o.mode, replaces: o.replaces}, first)
}

func printBindPushgateReview(out io.Writer, o bindPushgateOpts, review string) {
	_, _ = fmt.Fprintf(out, "Repository assignment for your human to review and apply:\n")
	_, _ = fmt.Fprintf(out, "  repository: %s\n  release:    %s\n  mode:       %s\n", o.repo, o.release, o.mode)
	if o.replaces != "" {
		_, _ = fmt.Fprintf(out, "  replaces:   %s (must end up off)\n", o.replaces)
	}
	if r := strings.TrimSpace(o.reason); r != "" {
		_, _ = fmt.Fprintf(out, "  reason:     %s\n", r)
	}
	_, _ = fmt.Fprintf(out, "\nOpen: %s\n", review)
	if openReviewURL(review) {
		_, _ = fmt.Fprintln(out, "(opened in your browser)")
	}
	_, _ = fmt.Fprintf(out, "\nIn the sheet: choose %s, enter the reason, press Sign and apply, and complete the approval.\n", strings.ToUpper(o.mode[:1])+o.mode[1:])
}

// runBindPushgateWait is the wait. The person's login is resolved before
// anything opens: without one the result could never be confirmed. When the
// wait was only the default, the review is still handed off first, because
// that is what an agent's shell is for; the exit is 2 so nothing reads the
// hand-off as an applied change.
func runBindPushgateWait(ctx context.Context, out io.Writer, o bindPushgateOpts, platformURL, origin, review string) error {
	sess, err := resolvePolicySession(platformURL)
	if err != nil {
		// A replacement is never handed off unchecked: without the login the
		// repository cannot be read, so nothing opens.
		if o.waitImplicit && o.replaces == "" {
			printBindPushgateReview(out, o, review)
			return withExit(waitExitUnknown, fmt.Errorf("handed off, not confirmed: this command cannot read the result without your cilock login (%w); pass --wait=false to hand off without confirming", err))
		}
		return withExit(waitExitUnknown, fmt.Errorf("--wait needs your cilock login to read the result: %w", err))
	}
	return waitForChange(ctx, out, assignmentChange{release: o.release, mode: o.mode, replaces: o.replaces}, assignmentWait{
		// The origin discovered once, for the review and every read.
		read: newGateAssignmentReader(origin, o.repo, sess.cred.Token, gateReadClient).read,
		open: func() { printBindPushgateReview(out, o, review) },
		labels: func(ctx context.Context, ids []string) map[string]gateReleaseLabel {
			// Names are display only: a slow platform must not hold the
			// result back past --timeout, so the lookup is bounded and the
			// report falls back to release ids.
			ctx, cancel := context.WithTimeout(ctx, assignmentReadTimeout)
			defer cancel()
			return releaseLabelsFor(ctx, sess, ids)
		},
		interval: assignmentWaitInterval,
		timeout:  o.timeout,
		now:      time.Now,
		sleep:    sleepCtx,
	})
}
