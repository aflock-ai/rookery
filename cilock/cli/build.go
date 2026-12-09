// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

// `cilock build`: a repository's builds as a per-target trace policy, each
// target traced on its own and reused while its inputs are unchanged
// (docs/design/planned/per-target-trace-policy.md).
//
//	init    draft a trace policy from the repository's build roots
//	plan    ask the platform which targets this commit still needs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/aflock-ai/rookery/attestation/buildinputs"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/buildplan"
	"github.com/aflock-ai/rookery/cilock/internal/config"
)

const (
	defaultTracePolicy = ".cilock/trace-policy.json"
	labelPlan          = "plan"
	statusReused       = "reused"
	statusTraced       = "traced"
	buildEvaluatePath  = "/api/pushgate/build-policy/evaluate"
)

type buildOpts struct {
	dir         string
	policy      string
	platformURL string
	jsonOut     bool
}

func (o *buildOpts) bind(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.dir, "working-dir", ".", "repository directory")
	cmd.Flags().StringVar(&o.policy, "policy", defaultTracePolicy, "trace policy, relative to the repository root")
	cmd.Flags().StringVar(&o.platformURL, "platform-url", "", "TestifySec platform URL (default: the logged-in platform)")
	cmd.Flags().BoolVar(&o.jsonOut, "json", false, "print JSON")
}

// say writes one line of terminal output; a failed terminal write has no
// one left to report to.
func say(w io.Writer, format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }

// BuildCmd is `cilock build`.
func BuildCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "build",
		Short: "Trace a repository's builds per target, rebuilding only what changed",
		Long: `Trace a repository's builds as a per-target trace policy.

A trace policy lists the repository's build targets: a name, the files the
build reads (globs), the command, and where it writes its product. Each target
is one step, push-build-<name>. A target whose inputs did not change since a
traced build is answered by that build and does not run again.

  cilock build init              draft .cilock/trace-policy.json
  cilock build plan              which targets this commit still needs

The platform's answer is advisory: it never admits or refuses a push.`,
	}
	cmd.AddCommand(buildInitCmd(), buildPlanCmd())
	for _, c := range cmd.Commands() {
		c.SilenceUsage = true // a runtime refusal is not a usage error
	}
	return cmd
}

// repoRoot is dir's git top level.
func repoRoot(dir string) (string, error) {
	out, err := exec.Command("git", "-C", dir, "rev-parse", "--show-toplevel").Output() //nolint:gosec // fixed argv
	if err != nil {
		return "", fmt.Errorf("%s is not inside a git repository (cilock build digests the committed tree)", dir)
	}
	return strings.TrimSpace(string(out)), nil
}

func repoGitOut(root string, args ...string) string {
	out, err := exec.Command("git", append([]string{"-C", root}, args...)...).Output() //nolint:gosec // fixed argv
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// originURL is the origin remote, which the platform uses only to FIND the
// registered repository; the repository's identity is the row id it answers.
// Its userinfo is dropped: an origin such as https://user:token@host/org/repo
// carries a git credential, which must never reach the platform.
func originURL(root string) string {
	return withoutCredentials(repoGitOut(root, "remote", "get-url", "origin"))
}

// withoutCredentials removes the userinfo of a URL-form remote (any user,
// since a bare token is often sent as the user) and of an scp-form remote
// whose user part carries a password. The plain scp user (git@host:org/repo)
// stays: it names an account, not a secret.
func withoutCredentials(remote string) string {
	if strings.Contains(remote, "://") {
		u, err := url.Parse(remote)
		if err != nil {
			return ""
		}
		u.User = nil
		return u.String()
	}
	if at := strings.LastIndex(remote, "@"); at >= 0 && strings.Contains(remote[:at], ":") {
		return remote[at+1:]
	}
	return remote
}

func buildInitCmd() *cobra.Command {
	var o buildOpts
	var force bool
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Draft a trace policy from the repository's build roots",
		Long: `Draft a trace policy from the repository's build roots.

init reads the committed tree, proposes one target per build root it
recognises, and prints the questions it could not answer. It is a draft for an
agent or a person to finish: the inputs of each target must cover every file
its build reads, or the platform refuses the trace as inputs-too-narrow.`,
		RunE: func(cmd *cobra.Command, _ []string) error { return runBuildInit(cmd, o, force) },
	}
	o.bind(cmd)
	cmd.Flags().BoolVar(&force, "force", false, "overwrite an existing policy")
	return cmd
}

func runBuildInit(cmd *cobra.Command, o buildOpts, force bool) error {
	root, err := repoRoot(o.dir)
	if err != nil {
		return err
	}
	tree, err := buildplan.Tree(root)
	if err != nil {
		return err
	}
	// Name a top-level target after the repository, not the checkout
	// directory: two clones must name (and so reuse) the same target.
	name := filepath.Base(root)
	if u := strings.TrimSuffix(originURL(root), ".git"); u != "" {
		name = path.Base(u)
	}
	d := buildplan.Detect(root, name, tree)
	if err := writePolicy(root, o.policy, d.Policy, force); err != nil {
		return err
	}
	w := cmd.OutOrStdout()
	if o.jsonOut {
		return json.NewEncoder(w).Encode(d)
	}
	printDraft(w, o.policy, d, tree)
	return nil
}

// writePolicy writes the policy at name under root. The path is the
// repository's, so a committed symlink at it or at any directory on the way
// could point the write at a file outside the repository: such a path is
// refused, and the policy replaces its directory entry by rename, so even a
// path swapped after the check never truncates a symlink's target.
func writePolicy(root, name string, p buildinputs.Policy, force bool) error {
	out, err := policyTarget(root, name, force)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
		return err
	}
	return replaceFile(out, append(b, '\n'))
}

// policyTarget is where name under root may be written: inside root, with no
// symlink at it or at any directory on the way, and not an existing policy
// unless force.
func policyTarget(root, name string, force bool) (string, error) {
	out := filepath.Join(root, name)
	rel, err := filepath.Rel(root, out)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%s is outside the repository", name)
	}
	dir := root
	parts := strings.Split(rel, string(filepath.Separator))
	for _, part := range parts[:len(parts)-1] {
		dir = filepath.Join(dir, part)
		if fi, err := os.Lstat(dir); err == nil && !fi.IsDir() {
			return "", fmt.Errorf("%s: %s is not a directory (a symlink is refused)", name, dir)
		}
	}
	if fi, err := os.Lstat(out); err == nil {
		if !fi.Mode().IsRegular() {
			return "", fmt.Errorf("%s is not a regular file (a symlink is refused): remove it first", name)
		}
		if !force {
			return "", fmt.Errorf("%s exists: pass --force to overwrite it", name)
		}
	}
	return out, nil
}

// replaceFile writes b to a temporary file beside out and renames it over
// out, replacing the directory entry and never writing through it.
func replaceFile(out string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(out), ".trace-policy-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil { //nolint:gosec // a policy file the user commits and shares
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), out)
}

func coveredFiles(t buildinputs.Target, tree []buildinputs.TreeFile) int {
	n := 0
	for _, f := range tree {
		if t.Covers(f.Path) {
			n++
		}
	}
	return n
}

func printDraft(w io.Writer, name string, d buildplan.Draft, tree []buildinputs.TreeFile) {
	say(w, "wrote %s with %d target(s):\n", name, len(d.Policy.Targets))
	for _, t := range d.Policy.Targets {
		say(w, "  %-24s %3d files  %s\n", t.Name, coveredFiles(t, tree), strings.Join(t.Command, " "))
	}
	if len(d.Questions) > 0 {
		say(w, "\nanswer before the first run:\n")
	}
	for _, q := range d.Questions {
		if q.Target != "" {
			say(w, "  - [%s] %s\n", q.Target, q.Ask)
		} else {
			say(w, "  - %s\n", q.Ask)
		}
	}
	say(w, "\ncommit %s, then: cilock build plan\n", name)
}

// buildCtx is a loaded repository: its root, origin, policy, commit and tree.
type buildCtx struct {
	root, origin, commit string
	policy               buildinputs.Policy
	tree                 []buildinputs.TreeFile
	dirty                []string
	// faults are the policy's targets that cannot be judged; policy holds
	// the rest, so one bad target never stops the others.
	faults []targetFault
}

// maxPolicyBytes bounds the policy read: a trace policy is a few KiB.
const maxPolicyBytes = 1 << 20

// policyAtCommit is the policy file name as committed in commit: a regular
// file (never a symlink or submodule) of at most maxPolicyBytes.
func policyAtCommit(root, commit, name string) ([]byte, error) {
	rel := filepath.ToSlash(filepath.Clean(name))
	if filepath.IsAbs(name) || rel == ".." || strings.HasPrefix(rel, "../") {
		return nil, fmt.Errorf("%s is outside the repository", name)
	}
	entry := repoGitOut(root, "ls-tree", "--long", commit, "--", rel)
	f := strings.Fields(entry)
	if len(f) < 4 {
		return nil, fmt.Errorf("%s is not committed at %.12s (run `cilock build init`, then commit it)", name, commit)
	}
	if f[0] != "100644" && f[0] != "100755" {
		return nil, fmt.Errorf("%s is not a regular file at %.12s (mode %s)", name, commit, f[0])
	}
	if size, err := strconv.ParseInt(f[3], 10, 64); err != nil || size > maxPolicyBytes {
		return nil, fmt.Errorf("%s at %.12s is larger than %d bytes", name, commit, maxPolicyBytes)
	}
	out, err := exec.Command("git", "-C", root, "cat-file", "blob", f[2]).Output() //nolint:gosec // fixed argv; f[2] is ls-tree's object id
	if err != nil {
		return nil, fmt.Errorf("read %s at %.12s: %w", name, commit, err)
	}
	return out, nil
}

func loadBuild(o buildOpts) (*buildCtx, error) {
	root, err := repoRoot(o.dir)
	if err != nil {
		return nil, err
	}
	c := &buildCtx{root: root, origin: originURL(root), commit: repoGitOut(root, "rev-parse", "--verify", "HEAD^{commit}")}
	if c.commit == "" {
		return nil, errors.New("the repository has no commit yet: commit before building")
	}
	// The policy is read from the commit the platform is asked about, as the
	// tree is: a working-tree edit (a target removed before committing) must
	// never be judged as that commit's policy (Codex, #18161).
	raw, err := policyAtCommit(root, c.commit, o.policy)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c.policy); err != nil {
		return nil, fmt.Errorf("%s: %w", o.policy, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: more than one JSON value: a policy is one object", o.policy)
	}
	c.policy, c.faults = splitPolicy(c.policy)
	if len(c.policy.Targets) == 0 {
		return nil, fmt.Errorf("%s: no target can be judged (%d refused, first: %s: %s)", o.policy, len(c.faults), firstFault(c.faults).Target, firstFault(c.faults).Why)
	}
	if c.tree, err = buildplan.Tree(root); err != nil {
		return nil, err
	}
	c.dirty, _ = buildplan.Dirty(root)
	return c, nil
}

// errNoSession is a platform call made with no identity to make it.
var errNoSession = errors.New("no session")

// agentBearers holds one exchanged agent bearer per platform for this
// process only (never written anywhere): every exchange counts against the
// platform's per-source limit, and each traced target spends one too.
var agentBearers = map[string]string{}

// platform resolves the platform URL and the bearer that asks it. An enrolled
// agent asks with the identity it signs with, so a CI machine needs no
// person's session (the platform holds the agent to its own repositories);
// otherwise the logged-in person's session asks.
func platform(o buildOpts) (base, token string, err error) {
	base = o.platformURL
	if base == "" {
		base = auth.ActivePlatformURL()
	}
	if base == "" {
		base = config.DefaultPlatformURL
	}
	// As in cilock run, an enrolled agent wins and no failure on its path
	// falls through to the person's session: a broken or expired enrollment
	// must not quietly change who asks, and with it the repositories in scope.
	a, aerr := auth.ResolveAgentCredential(base)
	if aerr != nil {
		return base, "", fmt.Errorf("read the enrolled agent credential for %s: %w", base, aerr)
	}
	if a != nil {
		token, err := agentBearer(base, a)
		return base, token, err
	}
	cred, err := auth.Lookup(base)
	if err != nil || cred == nil || cred.Token == "" {
		return base, "", fmt.Errorf("%w: no enrolled agent and not logged in to %s: enroll this machine (cilock enroll agent --tenant <tenant-uuid> --device --platform-url %s) or log in (cilock login --platform-url %s)", errNoSession, base, base, base)
	}
	return base, cred.Token, nil
}

// agentBearer is the bearer an enrolled agent asks with, exchanged once per
// platform and cached.
func agentBearer(base string, a *auth.AgentCredential) (string, error) {
	if err := a.CheckSigningEligibility(time.Now()); err != nil {
		return "", fmt.Errorf("agent %s cannot ask %s: %w (re-enroll it: cilock enroll agent --tenant <tenant-uuid> --platform-url %s)", a.AgentID, base, err, base)
	}
	if cached, ok := agentBearers[base]; ok {
		return cached, nil
	}
	id, err := auth.ExchangeAgentCredential(base, *a)
	if err != nil {
		return "", fmt.Errorf("agent %s could not be exchanged at %s: %w", a.AgentID, base, err)
	}
	if id.UploadToken == "" {
		return "", fmt.Errorf("%s minted no bearer for agent %s", base, a.AgentID)
	}
	agentBearers[base] = id.UploadToken
	return id.UploadToken, nil
}

// buildTarget is one target of the platform's report.
type buildTarget struct {
	Target   string   `json:"target"`
	Digest   string   `json:"digest"`
	Files    int      `json:"files"`
	Status   string   `json:"status"`
	Why      string   `json:"why"`
	Evidence string   `json:"evidence"`
	Commit   string   `json:"commit"`
	Tracer   string   `json:"tracer"`
	Outside  []string `json:"outside"`
	Run      string   `json:"run"`
}

// buildReport is the platform's answer.
type buildReport struct {
	RepositoryID string        `json:"repository_id"`
	Commit       string        `json:"commit"`
	Passed       bool          `json:"passed"`
	Targets      []buildTarget `json:"targets"`
	Uncovered    []string      `json:"uncovered"`
	TreeSource   string        `json:"tree_source"`
	// NotJudged are the policy's targets this checkout refused before
	// asking (splitPolicy); any one fails the report.
	NotJudged []targetFault `json:"not_judged,omitempty"`
}

// withFaults adds the targets refused here to the platform's report, so
// neither format can say passed for the surviving subset alone.
func withFaults(r *buildReport, faults []targetFault) *buildReport {
	r.NotJudged = faults
	if len(faults) > 0 {
		r.Passed = false
	}
	return r
}

// evaluateRequest is the body of POST /api/pushgate/build-policy/evaluate.
// It names no tenant: the platform takes it from the session.
type evaluateRequest struct {
	Repository string                 `json:"repository"`
	Commit     string                 `json:"commit"`
	Label      string                 `json:"label"`
	Policy     buildinputs.Policy     `json:"policy"`
	Tree       []buildinputs.TreeFile `json:"tree"`
}

// platformCall sends one authenticated request and returns the body of a 200.
func platformCall(method, base, token, rel string, body []byte, timeout time.Duration, limit int64) ([]byte, error) {
	req, err := http.NewRequest(method, strings.TrimRight(base, "/")+rel, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("platform %s: %w", base, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, fmt.Errorf("platform %s: %w", base, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("platform %s answered %d: %s", base, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return b, nil
}

func evaluate(o buildOpts, c *buildCtx, label string) (*buildReport, error) {
	if c.origin == "" {
		return nil, errors.New("no origin remote: the platform finds the registered repository by its URL (git remote add origin <url>)")
	}
	base, token, err := platform(o)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(evaluateRequest{Repository: c.origin, Commit: c.commit, Label: label, Policy: c.policy, Tree: c.tree})
	if err != nil {
		return nil, err
	}
	b, err := platformCall(http.MethodPost, base, token, buildEvaluatePath, body, 2*time.Minute, 8<<20)
	if err != nil {
		return nil, err
	}
	var r buildReport
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("platform answer: %w", err)
	}
	return &r, nil
}

func printReport(w io.Writer, r *buildReport) {
	verdict := "FAIL"
	if r.Passed {
		verdict = "PASS"
	}
	say(w, "%s repository %s @ %.12s (advisory; tree supplied by this checkout)\n", verdict, r.RepositoryID, r.Commit)
	for _, t := range r.Targets {
		say(w, "  %-24s %-18s %s\n", t.Target, t.Status, t.Why)
		if len(t.Outside) > 0 {
			say(w, "  %-24s %-18s read outside its inputs: %s\n", "", "", strings.Join(t.Outside, ", "))
		}
		if t.Run != "" && needsRun(t.Status) {
			say(w, "  %-24s %-18s fix: %s\n", "", "", t.Run)
		}
	}
	for _, u := range r.Uncovered {
		say(w, "  uncovered build root: %s (no target's inputs include it)\n", u)
	}
}

func dirtyList(dirty []string) string { return strings.Join(dirty[:min(3, len(dirty))], ", ") }

func buildPlanCmd() *cobra.Command {
	var o buildOpts
	cmd := &cobra.Command{
		Use:   labelPlan,
		Short: "Ask the platform which targets this commit still needs",
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := loadBuild(o)
			if err != nil {
				return err
			}
			if len(c.dirty) > 0 {
				say(cmd.ErrOrStderr(), "warning: %d tracked file(s) differ from HEAD (%s): the digests cover the COMMITTED tree only\n", len(c.dirty), dirtyList(c.dirty))
			}
			r, err := evaluate(o, c, labelPlan)
			if err != nil {
				return err
			}
			withFaults(r, c.faults)
			if o.jsonOut {
				if err := json.NewEncoder(cmd.OutOrStdout()).Encode(r); err != nil {
					return err
				}
			} else {
				printReport(cmd.OutOrStdout(), r)
				printFaults(cmd.OutOrStdout(), c.faults)
			}
			return faultsError(c.faults)
		},
	}
	o.bind(cmd)
	return cmd
}

// needsRun is whether a target's status asks for a fresh traced build.
func needsRun(status string) bool { return status != statusReused && status != statusTraced }
