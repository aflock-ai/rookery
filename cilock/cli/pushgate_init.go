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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// `cilock pushgate init` sets a repository up for Pushgate with one approval
// page and one passkey (docs/design/planned/pushgate-init.md, judge #25285).
// It computes the setup bundle the model names (Bundle.lean setupBundle) and
// asks only for what is not yet granted (pending, init_idempotent). This
// slice prints the bundle (--plan); the platform's one-page ceremony that
// approves it is PR 2 of the design, and until it ships init approves nothing.

// Grant kinds, in the order the approval page lists them (Bundle.lean Grant).
const (
	initGrantConnect   = "connect"
	initGrantAgent     = "agent"
	initGrantPublish   = "policy"
	initGrantAssign    = "assign"
	initGrantCITrust   = "ci-trust"
	initGrantAdmission = "admission"
)

const (
	initMinTTL     = 15 * time.Minute // agent.go --ttl: 15m to 168h
	initMaxTTL     = 168 * time.Hour
	initDefaultTTL = 8 * time.Hour // the platform's default lifetime
)

var (
	initReleaseRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	initTagRe     = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,128}$`)
)

// initGrant is one item the approval page shows. Every field is shown, and a
// grant is satisfied only by a granted entry equal in every field, so the
// struct stays comparable with ==.
type initGrant struct {
	Kind            string `json:"kind"`
	Repo            string `json:"repo,omitempty"`
	TTLSeconds      int64  `json:"ttl_seconds,omitempty"`
	PolicySHA256    string `json:"policy_sha256,omitempty"`
	Definition      string `json:"definition,omitempty"`
	Tag             string `json:"tag,omitempty"`
	Mode            string `json:"mode,omitempty"`
	CI              string `json:"ci,omitempty"`
	Scope           string `json:"scope,omitempty"`
	AdmissionSHA256 string `json:"admission_sha256,omitempty"`
	// Presets is the connect item's required checks, sorted and comma-joined so
	// the struct stays comparable with ==. The edge fixes it, not init.
	Presets string `json:"presets,omitempty"`
}

// initSetup is the validated input to setupBundle.
type initSetup struct {
	Repo            string
	TTL             time.Duration
	PolicySHA256    string
	Definition      string
	Tag             string
	Mode            string
	CI              string
	AdmissionSHA256 string
}

// setupBundle is Bundle.lean setupBundle. CI trust is always read
// (setup_ci_read_only); the assigned policy is the published one
// (setup_assigns_published). Without CI the last two grants are absent.
func setupBundle(s initSetup) []initGrant {
	gs := []initGrant{
		{Kind: initGrantConnect, Repo: s.Repo},
		{Kind: initGrantAgent, Repo: s.Repo, TTLSeconds: int64(s.TTL / time.Second)},
		{Kind: initGrantPublish, PolicySHA256: s.PolicySHA256, Definition: s.Definition, Tag: s.Tag},
		{Kind: initGrantAssign, Repo: s.Repo, PolicySHA256: s.PolicySHA256, Definition: s.Definition, Tag: s.Tag, Mode: s.Mode},
	}
	if s.CI != "" {
		gs = append(gs,
			initGrant{Kind: initGrantCITrust, Repo: s.Repo, CI: s.CI, Scope: "read"},
			initGrant{Kind: initGrantAdmission, Repo: s.Repo, AdmissionSHA256: s.AdmissionSHA256})
	}
	return gs
}

// pendingGrants is Bundle.lean pending: the desired grants not yet granted.
func pendingGrants(desired, granted []initGrant) []initGrant {
	var out []initGrant
	for _, g := range desired {
		done := false
		for _, have := range granted {
			if have == g {
				done = true
				break
			}
		}
		if !done {
			out = append(out, g)
		}
	}
	return out
}

// approvalPages is how many browser pages a bundle opens: one for any
// non-empty bundle (approveBundle), none for an empty one.
func approvalPages(pending []initGrant) int {
	if len(pending) == 0 {
		return 0
	}
	return 1
}

// initPlanJSON is the --plan --json document.
type initPlanJSON struct {
	Version       string      `json:"version"`
	Repo          string      `json:"repo"`
	LedgerRead    bool        `json:"ledger_read"`
	ApprovalPages int         `json:"approval_pages"`
	Grants        []initGrant `json:"grants"`
}

type pushgateInitOpts struct {
	repo, policy, ci, admission string
	release, tag, mode          string
	ttl                         time.Duration
	plan, json                  bool
}

func pushgateInitCmd() *cobra.Command {
	o := &pushgateInitOpts{}
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Set a repository up for " + pushgateDisplayName + " with one approval page and one passkey",
		Long: `Compute what a repository needs to be gated by ` + pushgateDisplayName + `: the
repository connection, the coding agent's signing identity, the policy release
and its assignment, and, with --ci, read-only CI trust and the CI admission
policy. A person approves all of it on one page with one passkey; init asks
only for what is not yet granted.

This version prints the bundle (--plan). The one-page approval is not served
yet (judge #25285), so init without --plan approves nothing and says so.`,
		Example:       `  cilock pushgate init --repo owner/name --policy .pushgate/policy.json --ci github --admission .pushgate/admission.json --plan`,
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPushgateInit(cmd, o)
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.repo, "repo", "", "GitHub repository to gate (owner/name)")
	f.StringVar(&o.policy, "policy", "", "Policy file to publish and assign")
	f.StringVar(&o.ci, "ci", "", "CI provider to trust read-only (github)")
	f.StringVar(&o.admission, "admission", "", "CI admission policy file to sign (required with --ci)")
	f.StringVar(&o.release, "release", "", "Release name (default: the repository name)")
	f.StringVar(&o.tag, "tag", "v1", "Release tag")
	f.StringVar(&o.mode, "mode", pushgateModeWarn, "Assignment mode: warn or block")
	f.DurationVar(&o.ttl, "ttl", initDefaultTTL, "Agent signing identity lifetime (15m to 168h)")
	f.BoolVar(&o.plan, "plan", false, "Print the approval bundle and stop")
	f.BoolVar(&o.json, "json", false, "With --plan, print the bundle as one JSON object")
	return cmd
}

func (o *pushgateInitOpts) setup() (initSetup, error) {
	repo := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(o.repo), "github.com/"))
	repo = "github.com/" + repo
	if !bindPushgateRepoRe.MatchString(repo) || strings.Count(repo, "/") != 2 {
		return initSetup{}, fmt.Errorf("--repo %q: want a GitHub repository, owner/name", o.repo)
	}
	if o.mode != pushgateModeWarn && o.mode != pushgateModeBlock {
		return initSetup{}, fmt.Errorf("--mode %q: want warn or block", o.mode)
	}
	if o.ttl < initMinTTL || o.ttl > initMaxTTL || o.ttl%time.Second != 0 {
		return initSetup{}, fmt.Errorf("--ttl %s: want whole seconds, 15m to 168h", o.ttl)
	}
	release, err := o.releaseName(repo)
	if err != nil {
		return initSetup{}, err
	}
	if o.ci != "" && o.ci != "github" {
		return initSetup{}, fmt.Errorf("--ci %q: only github is supported", o.ci)
	}
	if (o.ci == "") != (o.admission == "") {
		return initSetup{}, errors.New("--ci and --admission go together: CI trust needs the admission policy that admits it")
	}
	policySum, err := initFileSHA256("--policy", o.policy)
	if err != nil {
		return initSetup{}, err
	}
	s := initSetup{Repo: repo, TTL: o.ttl, PolicySHA256: policySum, Definition: release, Tag: o.tag, Mode: o.mode, CI: o.ci}
	if o.admission != "" {
		if s.AdmissionSHA256, err = initFileSHA256("--admission", o.admission); err != nil {
			return initSetup{}, err
		}
	}
	return s, nil
}

// releaseName is --release (default: the repository name), checked with --tag.
func (o *pushgateInitOpts) releaseName(repo string) (string, error) {
	release := o.release
	if release == "" {
		release = repo[strings.LastIndex(repo, "/")+1:]
	}
	if !initReleaseRe.MatchString(release) {
		return "", fmt.Errorf("--release %q: letters, digits, . _ - and at most 128", release)
	}
	if !initTagRe.MatchString(o.tag) {
		return "", fmt.Errorf("--tag %q: letters, digits, . _ + - and at most 128", o.tag)
	}
	return release, nil
}

// initMaxPolicyBytes bounds a policy file; no policy is near it.
const initMaxPolicyBytes = 4 << 20

// initFileSHA256 reads one regular policy file of at most initMaxPolicyBytes,
// refuses one that is not a JSON object, and returns the digest of the exact
// bytes read. The type is checked on the opened handle, so a FIFO or device
// swapped in after a path check is still refused, and never read.
func initFileSHA256(flag, path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%s is required", flag)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscallNonblock, 0) //nolint:gosec // user-supplied policy path
	if err != nil {
		return "", fmt.Errorf("%s: %w", flag, err)
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s %s is not a regular file", flag, path)
	}
	b, err := io.ReadAll(io.LimitReader(f, initMaxPolicyBytes+1))
	if err != nil {
		return "", fmt.Errorf("%s: %w", flag, err)
	}
	if len(b) > initMaxPolicyBytes {
		return "", fmt.Errorf("%s %s is larger than %d bytes", flag, path, initMaxPolicyBytes)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(b, &obj); err != nil || obj == nil {
		// JSON null decodes into a nil map without an error.
		return "", fmt.Errorf("%s %s is not a JSON object", flag, path)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func runPushgateInit(cmd *cobra.Command, o *pushgateInitOpts) error {
	if !o.plan {
		return errors.New("the one-page setup approval is not served by the platform yet (judge #25285); run with --plan to print the bundle")
	}
	s, err := o.setup()
	if err != nil {
		return err
	}
	// The granted ledger is the platform's; this slice reads none of it, so
	// the plan is the bundle a fresh tenant would be asked for.
	pending := pendingGrants(setupBundle(s), nil)
	out := cmd.OutOrStdout()
	if o.json {
		// LedgerRead false: the count assumes nothing is granted yet.
		return json.NewEncoder(out).Encode(initPlanJSON{
			Version: "v1", Repo: s.Repo, LedgerRead: false, ApprovalPages: approvalPages(pending), Grants: pending,
		})
	}
	var b strings.Builder
	fmt.Fprintf(&b, "  Repository  %s\n  Policy      %s  source sha256:%s\n  Release     %s %s\n", s.Repo, o.policy, s.PolicySHA256, s.Definition, s.Tag)
	fmt.Fprintf(&b, "  Needs approval (%d page, 1 passkey):\n", approvalPages(pending))
	for _, g := range pending {
		fmt.Fprintf(&b, "    %s\n", initGrantLine(g))
	}
	b.WriteString("  Granted state is read by the platform when the approval page opens; this plan assumes none.\n")
	if _, err := io.WriteString(out, b.String()); err != nil {
		return fmt.Errorf("write the plan: %w", err)
	}
	return nil
}

func initGrantLine(g initGrant) string {
	switch g.Kind {
	case initGrantConnect:
		return fmt.Sprintf("connect     %s to Pushgate", g.Repo)
	case initGrantAgent:
		return fmt.Sprintf("agent       coding agent signing identity, %s only, %s", g.Repo, time.Duration(g.TTLSeconds)*time.Second)
	case initGrantPublish:
		return fmt.Sprintf("policy      sign and publish %s %s (source sha256:%s; the page shows the hydrated bytes)", g.Definition, g.Tag, g.PolicySHA256)
	case initGrantAssign:
		return fmt.Sprintf("assign      %s %s on %s, mode %s", g.Definition, g.Tag, g.Repo, g.Mode)
	case initGrantCITrust:
		return fmt.Sprintf("ci trust    %s workflow identity for %s, %s", g.CI, g.Repo, g.Scope)
	case initGrantAdmission:
		return fmt.Sprintf("admission   sign the CI admission policy (exact bytes, sha256:%s)", g.AdmissionSHA256)
	}
	return g.Kind
}
