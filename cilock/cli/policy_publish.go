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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/spf13/cobra"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
)

// `cilock policy publish` — the ONE-STEP ceremony.
//
// Before this command, publishing a policy was three acts and the middle one
// was impossible for an agent to perform honestly: draft (hydrate), sign
// (a human's key), push (create the release). An agent that ran all three
// signed as whatever session sat on the machine — which is exactly how a
// policy came to be signed at AAL1 with nobody asked (see
// docs/design/policy-publish-ceremony.md in the judge repository).
//
// publish keeps the human's act and removes the hand-off. It hydrates the
// source, starts a device sign-in whose APPROVAL is the exact hydrated
// document's sha256 plus the definition and tag, prints the URL for the
// human, and waits. The human reads what the policy requires on the approve
// page, steps up to a passkey when the tenant requires it, and approves. The
// platform then signs those exact bytes AS THE APPROVER, at the assurance
// level it observed, and creates the release. The agent never holds a key and
// the human never runs a second command.
//
// What this command can NOT do, by construction: publish anything the human
// did not see. The approval is digested by the platform from the bytes the
// page rendered, and the publish endpoint refuses a document whose sha256 is
// not the one inside that approval.
const (
	// policyPublishScope is the approval scope: what the platform grants a
	// sign-in that carries a publish approval, honored only by the bound
	// publish endpoint. Not policy:publish — that is a standing grant the
	// GraphQL publication mutations also honor, and a human approving one
	// document must not be handing this CLI a bearer for any release. The
	// platform grants this scope regardless of what is requested here
	// (RFC 6749 §3.3); requesting it keeps the consent screen honest.
	policyPublishScope   = "sign:policy-approval"
	policyPublishPath    = "/api/pushgate/policies/publish"
	policyPublishKind    = "pushgate.policy-publish.v1"
	policyPublishTimeout = 15 * time.Minute
)

type policyPublishOpts struct {
	file        string
	definition  string
	tag         string
	description string
	platformURL string
	datatype    string
	asHuman     bool
	catalog     string
	// expectSHA256 is the hydrated digest `policy draft` printed: publish
	// refuses before anyone is asked to approve when the platform now
	// hydrates the source to other bytes (judge #25106).
	expectSHA256 string
}

// publishHumanSignIn is --as-human's identity: a fresh browser sign-in the
// person approves now, held in memory for this command and never stored. The
// stored login is never read on this path. A terminal is no proof that a
// person is present (an agent can allocate a pseudoterminal); an approval on
// the platform's own page is, so the contract's rule against using a human
// session headless (pushgate-agent-policy-contract.md, "Credential and key
// boundaries") holds. A var so tests do not open a browser.
var publishHumanSignIn = func(platformURL string) (*auth.Credential, error) {
	return auth.BrowserLogin(platformURL, auth.LoginParams{Purpose: "publish a policy"})
}

// policyPublishApproval mirrors the platform's struct field for field. It is
// what the human is shown and what the platform digests; cilock builds it,
// sends it with the device-code request, and sends it again with the publish
// call, but never computes its digest — a client-claimed digest is not read.
type policyPublishApproval struct {
	Kind         string   `json:"kind"`
	Definition   string   `json:"definition"`
	Tag          string   `json:"tag"`
	PayloadType  string   `json:"payload_type"`
	PolicySHA256 string   `json:"policy_sha256"`
	Summary      []string `json:"summary,omitempty"`
	Description  string   `json:"description,omitempty"`
	// CatalogSHA256 names the --catalog sidecar's exact bytes, so the
	// person's approval binds the catalog as it binds the policy. Absent: the
	// release carries no catalog, and an older platform sees no new key.
	CatalogSHA256 string `json:"catalog_sha256,omitempty"`
}

type policyPublishResult struct {
	DefinitionID string `json:"definition_id"`
	Definition   string `json:"definition"`
	ReleaseID    string `json:"release_id"`
	Tag          string `json:"tag"`
	PolicyGitoid string `json:"policy_gitoid"`
	PolicySHA256 string `json:"policy_sha256"`
	ACR          string `json:"acr"`
	// SignerEmail is who the platform signed AS — the human who approved,
	// resolved from the ceremony credential — which is not necessarily the
	// email of the session this command holds.
	SignerEmail string `json:"signer_email"`
	Replayed    bool   `json:"replayed"`
}

// approvalIsForHydration refuses an approval the platform minted for a tenant
// other than the one the document was hydrated for. The hydration is bound
// to the session's tenant (verifyResponseTenant); the human's approval may
// have been granted in any tenant they belong to, and a credential for
// tenant B presented with bytes hydrated for tenant A would publish the
// release in B. The platform reports the tenant it minted for; an approval
// that does not say is not trusted to be the right one.
func approvalIsForHydration(approvedTenant, hydratedTenant string) error {
	switch {
	case hydratedTenant == "":
		return fmt.Errorf("the hydration response named no tenant; refusing to publish")
	case approvedTenant == "":
		return fmt.Errorf("the approval named no tenant; refusing to publish a document hydrated for tenant %s with it", hydratedTenant)
	case approvedTenant != hydratedTenant:
		return fmt.Errorf("the approval was granted in tenant %s but the document was hydrated for tenant %s; approve in the tenant the policy belongs to", approvedTenant, hydratedTenant)
	}
	return nil
}

// publishSignedLine renders who signed, from what the PLATFORM reported. A
// platform that did not name the signer gets the level alone: the session's
// own email is not evidence of who approved.
func publishSignedLine(res *policyPublishResult) string {
	if res.SignerEmail == "" {
		return "at " + res.ACR
	}
	return res.SignerEmail + " at " + res.ACR
}

func PolicyPublishCmd() *cobra.Command {
	var o policyPublishOpts
	cmd := &cobra.Command{
		Use:   "publish",
		Short: "Hydrate a policy, ask a human to sign it, and publish the release — one step",
		Long: `publish is draft + sign + push as a single ceremony.

With an enrolled agent on this machine, the agent asks with its own
credential instead: it opens a review on the platform, prints the approve URL
and the policy digest for its human, and waits. It never signs and never
falls back to a human login. A person on that machine passes --as-human
instead: they approve a fresh sign-in in their browser (held in memory, never
stored), then the ceremony below runs as them.

Otherwise it hydrates the hand-authored source against the platform, then starts a
sign-in whose approval names the exact hydrated document. A person opens the
printed URL, reads what the policy requires, and approves with a passkey. The
URL opens on any machine with a browser, so a headless build host needs none
and there is no --no-browser flag: run publish there and approve from a
workstation. The platform signs those exact bytes as that person, never as the caller and never
at a lower assurance than the session it observed, and creates the release.

The caller holds no key, and the approver runs no second command. The
release is created Off; turning it on for a repository stays a separate act on
Pushgate.`,
		Example: `  # Publish v1 of judge-gates from a hand-authored source
  cilock policy publish -f deploy/pushgate/judge-gates.policy.json -d judge-gates -t v1

  # The same, by a person at their terminal on a machine with an enrolled agent
  cilock policy publish -f deploy/pushgate/judge-gates.policy.json -d judge-gates -t v1 --as-human`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Past flag parsing, a failure is a refusal, not a usage error:
			// printing the flag table first buried the one line that said
			// what to do. A missing flag still prints usage.
			cmd.SilenceUsage = true
			return runPolicyPublish(cmd, o)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&o.file, "file", "f", "", "Path to the hand-authored policy source (required)")
	f.StringVarP(&o.definition, "definition", "d", "", "PolicyDefinition name; created if it does not exist (required)")
	f.StringVarP(&o.tag, "tag", "t", "", "Release tag, e.g. v1 (required)")
	f.StringVar(&o.description, "description", "", "Description used only when the ceremony creates a new PolicyDefinition")
	f.StringVar(&o.platformURL, "platform-url", "", "TestifySec platform URL (default: the logged-in platform)")
	f.StringVar(&o.catalog, "catalog", "", "Path to the policy catalog to publish beside the release: the refusal codes its rego denies emit. Checked against the policy before anyone is asked to approve")
	f.StringVar(&o.expectSHA256, "expect-sha256", "", "Refuse before asking for approval unless the hydrated policy is exactly these bytes: the hex sha256 `cilock policy draft` printed")
	f.BoolVar(&o.asHuman, "as-human", false, "Run the ceremony with your own cilock login even though an agent is enrolled here (you approve a fresh sign-in in your browser first)")
	f.StringVar(&o.datatype, datatypeFlag, policy.PolicyPredicate, "Policy payload type (unset: "+policy.PolicyPredicateV02+" when a step declares about)")
	_ = cmd.MarkFlagRequired("file")
	_ = cmd.MarkFlagRequired("definition")
	_ = cmd.MarkFlagRequired("tag")
	return cmd
}

func runPolicyPublish(cmd *cobra.Command, o policyPublishOpts) error {
	out := cmd.OutOrStdout()
	ctx := cmdContext(cmd)

	// An enrolled agent asks with its own credential; the login is never
	// its fallback (docs/design/agent-requested-policy-publish.md §7). A
	// person says otherwise with --as-human, chosen before anything is asked
	// and proven by a sign-in they approve now, never by a stored session
	// (docs/design/planned/policy-terminal-ux.md, B1).
	platformURL := resolvePolicyPlatformURL(o.platformURL)
	if err := normalizeExpectSHA256(&o, cmd.Flags().Changed("expect-sha256")); err != nil {
		return err
	}
	catalog, err := readPublishCatalog(o.catalog, cmd.Flags().Changed("catalog"))
	if err != nil {
		return err
	}
	sess, source, agent, err := selectPublishIdentity(cmd, &o, platformURL)
	if err != nil {
		return err
	}
	if agent != nil {
		if catalog != nil {
			return errCatalogWithAgent
		}
		return runAgentPolicyPublish(cmd, o, platformURL, agent)
	}

	// 1. HYDRATE — the same call `policy draft` makes, so what the human
	// approves is the document the platform itself completed, and the summary
	// on the approve page is the platform's own reading of it.
	hyd, err := hydrateForPublish(cmd, sess, o, source)
	if err != nil {
		return err
	}
	if err := checkPublishCatalog(out, catalog, o.datatype, hyd.HydratedSource); err != nil {
		return err
	}

	// 2. THE APPROVAL — what the human will be shown and what binds their
	// signature. The sha256 is computed over the hydrated bytes this process
	// holds, and step 4 sends those same bytes; the platform refuses the pair
	// if they disagree.
	sum := sha256.Sum256([]byte(hyd.HydratedSource))
	approval := policyPublishApproval{
		Kind:         policyPublishKind,
		Definition:   o.definition,
		Tag:          o.tag,
		PayloadType:  o.datatype,
		PolicySHA256: hex.EncodeToString(sum[:]),
		Summary:      *hyd.ApprovalLines,
		Description:  o.description,
	}
	catalogBytes := catalog.bind(&approval)
	approvalJSON, err := json.Marshal(approval)
	if err != nil {
		return err
	}

	// 3. THE HUMAN'S ACT. The device sign-in carries the approval; the
	// platform shows it, gates it at AAL2 when the tenant requires it, and
	// mints a credential bound to the digest of exactly those bytes.
	approved, err := auth.DeviceApproval(ctx, sess.platformURL, auth.ApprovalRequest{
		ClientID: "cilock",
		Scopes:   []string{policyPublishScope},
		Approval: approvalJSON,
		Timeout:  policyPublishTimeout,
		Prompt:   func(userCode, url string) { writePublishApprovalPrompt(out, url, userCode) },
	})
	if err != nil {
		return err
	}
	// The approval must be for the tenant the document was hydrated for:
	// the credential decides which tenant the release lands in.
	if err := approvalIsForHydration(approved.TenantID, hyd.TenantID); err != nil {
		return err
	}

	// 4. PUBLISH. The credential signs as the human, for this document only.
	res, err := postPolicyPublish(ctx, sess.platformURL, approved.Token, approvalJSON, hyd.HydratedSource, catalogBytes)
	if err != nil {
		return err
	}

	printPublishResult(out, res, sess.platformURL)
	return nil
}

// hydrateForPublish hydrates the source and holds the answer to the bytes
// sent, the bytes returned and the session's tenant, then prints the
// platform's summary.
func hydrateForPublish(cmd *cobra.Command, sess *policySession, o policyPublishOpts, source string) (*policyHydrateResponse, error) {
	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "Hydrating %s against %s ...\n", o.file, sess.platformURL)
	hyd, err := hydratePolicySource(cmdContext(cmd), sess, o.datatype, source)
	if err != nil {
		return nil, err
	}
	if !hyd.Valid {
		return nil, refusedHydrationError(cmd.ErrOrStderr(), o.file, hyd)
	}
	if hyd.HydratedSource == "" {
		return nil, fmt.Errorf("platform reported %s valid but returned no hydrated policy", o.file)
	}
	if err := verifyHydratedDigest(hyd); err != nil {
		return nil, err
	}
	if err := verifySourceDigest(hyd, source); err != nil {
		return nil, err
	}
	if err := verifyResponseTenant(hyd, sess.cred.TenantID); err != nil {
		return nil, err
	}
	if err := checkExpectedHydration(hyd, o.expectSHA256); err != nil {
		return nil, err
	}
	if hyd.ApprovalLines == nil {
		return nil, errNoApprovalLines(sess.platformURL)
	}
	printApprovalLines(out, *hyd.ApprovalLines, hyd.Summary)
	return hyd, nil
}

// errNoApprovalLines refuses a hydration that carries no approval_lines. The
// publish endpoint accepts only the platform's own rendering of the bytes, so
// cilock does not guess one: a platform that does not say what its approve
// page shows is one whose ceremony this cilock cannot complete.
func errNoApprovalLines(platformURL string) error {
	return fmt.Errorf("the platform at %s returned no approval_lines with the hydrated policy, so cilock cannot know the exact text the approve page must show; cilock does not render that text itself (the platform refuses any rendering but its own). Upgrade the platform, or use the cilock it serves at /api/tools", platformURL)
}

// printApprovalLines shows the person, before anyone is asked to approve,
// exactly the lines the approve page will show, as the platform rendered
// them, followed by the platform's gaps.
func printApprovalLines(out io.Writer, lines []string, summary *policyHydrateSummary) {
	_, _ = fmt.Fprintf(out, "\nWhat you will approve (the platform's words, shown verbatim on the approve page):\n")
	for _, line := range lines {
		_, _ = fmt.Fprintf(out, "  %s\n", line)
	}
	if summary != nil {
		printSummaryGaps(out, summary.Gaps)
	}
}

// normalizeExpectSHA256 accepts --expect-sha256 as draft prints it, bare or
// with its sha256: prefix, and refuses anything that is not a sha256. A flag
// given empty is refused too: a script whose digest variable came out empty
// must not publish unpinned (judge #25106 review).
func normalizeExpectSHA256(o *policyPublishOpts, given bool) error {
	if !given {
		return nil
	}
	want := strings.ToLower(strings.TrimPrefix(o.expectSHA256, "sha256:"))
	if b, err := hex.DecodeString(want); err != nil || len(b) != sha256.Size {
		return fmt.Errorf("--expect-sha256 %q is not a hex sha256; pass the hydrated digest `cilock policy draft` printed", o.expectSHA256)
	}
	o.expectSHA256 = want
	return nil
}

// checkExpectedHydration refuses hydrated bytes other than the ones a person
// reviewed after `policy draft`: the source or the platform's trust roots
// changed since, and the approval would be over a document nobody read.
func checkExpectedHydration(hyd *policyHydrateResponse, want string) error {
	if want == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(hyd.HydratedSource))
	if got := hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("the platform hydrated the source to sha256:%s, not the sha256:%s you reviewed (--expect-sha256); the source or the platform's trust roots changed since the draft, so nobody is asked to approve it. Run `cilock policy draft` again and review the new document", got, want)
	}
	return nil
}

// selectPublishIdentity is who publishes: --as-human's fresh sign-in, else an
// enrolled agent (returned, and the caller takes the agent path), else the
// stored login.
func selectPublishIdentity(cmd *cobra.Command, o *policyPublishOpts, platformURL string) (*policySession, string, *auth.AgentCredential, error) {
	if o.asHuman {
		sess, source, err := humanPublishSession(cmd, o, platformURL)
		return sess, source, nil, err
	}
	agent, err := selectPublishAgent(platformURL)
	if err != nil || agent != nil {
		return nil, "", agent, err
	}
	sess, source, err := loginPublishSession(cmd, o, platformURL)
	return sess, source, nil, err
}

// humanPublishSession is --as-human: the source first, so a typo in -f does
// not cost the person an approval, then a fresh sign-in they approve now.
func humanPublishSession(cmd *cobra.Command, o *policyPublishOpts, platformURL string) (*policySession, string, error) {
	source, datatype, err := readTypedPolicySource(cmd, o.file, o.datatype)
	if err != nil {
		return nil, "", err
	}
	o.datatype = datatype
	if agent, _ := storedAgent(platformURL); agent != nil {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Publishing as you, not as the enrolled agent %s: approve the sign-in in your browser first.\n", agent.AgentID)
	}
	cred, err := publishHumanSignIn(platformURL)
	if err != nil {
		return nil, "", fmt.Errorf("--as-human: the sign-in was not approved: %w", err)
	}
	if cred == nil || cred.Token == "" || cred.TenantID == "" {
		return nil, "", fmt.Errorf("--as-human: the sign-in returned no session with a tenant; nothing was published")
	}
	return &policySession{platformURL: platformURL, cred: cred}, source, nil
}

// loginPublishSession is the path with no enrolled agent: the stored login.
func loginPublishSession(cmd *cobra.Command, o *policyPublishOpts, platformURL string) (*policySession, string, error) {
	// The platform resolved once: the agent check and the login use the same one.
	sess, err := resolvePolicySession(platformURL)
	if err != nil {
		return nil, "", err
	}
	source, datatype, err := readTypedPolicySource(cmd, o.file, o.datatype)
	if err != nil {
		return nil, "", err
	}
	o.datatype = datatype
	return sess, source, nil
}

// writePublishApprovalPrompt is what publish prints while the approval is
// pending.
func writePublishApprovalPrompt(out io.Writer, url, userCode string) {
	_, _ = fmt.Fprintf(out, "\nApproval needed: a person opens this URL on any machine with a browser (this host needs none), enters the code and approves the publish:\n")
	_, _ = fmt.Fprintf(out, "  %s\n  code: %s\n\nWaiting for approval (%s) ...\n", url, userCode, policyPublishTimeout)
}

// printPublishResult is the completion block: what was published, the
// signature the PLATFORM reported, and the human's next step. The next step
// names the Pushgate origin the platform advertises in discovery; with no such
// origin there is nowhere to send the human, so the line is omitted rather
// than pointing at a host derived from the platform's name.
func printPublishResult(out io.Writer, res *policyPublishResult, platformURL string) {
	verb := "published"
	if res.Replayed {
		verb = "already published (replayed)"
	}
	_, _ = fmt.Fprintf(out, "\n✓ %s %s %s\n", verb, res.Definition, res.Tag)
	_, _ = fmt.Fprintf(out, "  release:  %s\n  policy:   sha256:%s\n  gitoid:   %s\n  signed:   %s\n",
		res.ReleaseID, res.PolicySHA256, res.PolicyGitoid, publishSignedLine(res))
	if origin := publishNextStepPushgateOrigin(platformURL); origin != "" {
		_, _ = fmt.Fprintf(out, "\nNext: a person turns it on for a repository (Warn first): %s\n", assignReviewURL(origin, res.ReleaseID, ""))
		_, _ = fmt.Fprintf(out, "  or: cilock policy bind pushgate --release %s --repo github.com/<owner>/<name> --mode warn\n", res.ReleaseID)
	}
}

// publishNextStepPushgateOrigin returns the scheme://host of the Pushgate the
// platform advertises, or "" when discovery fails, advertises none, or
// advertises something that is not a bare secure origin. The result is shown
// to a person as a link, so a path, query or userinfo is refused rather than
// printed.
func publishNextStepPushgateOrigin(platformURL string) string {
	advertised, err := discoverPushgateOrigin(platformURL)
	if err != nil || advertised == "" {
		return ""
	}
	if config.RequireSecurePlatformURL(advertised) != nil {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(advertised))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// catalog is the --catalog bytes exactly as read, "" for none; the platform
// stores them only when they hash to the approval's catalog_sha256.
func postPolicyPublish(ctx context.Context, platformURL, bearer string, approval json.RawMessage, hydrated, catalog string) (*policyPublishResult, error) {
	fields := map[string]any{"approval": approval, "source": hydrated}
	if catalog != "" {
		fields["catalog"] = catalog
	}
	body, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	url := strings.TrimRight(platformURL, "/") + policyPublishPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	// Same-origin redirects only: this request carries the ceremony credential
	// AND the policy bytes, and Go re-sends Authorization across a redirect.
	client := &http.Client{Timeout: policyHydrateTimeout, CheckRedirect: config.SameOriginRedirect}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("call policy publish on %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read the publish response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, publishStatusError(platformURL, resp.StatusCode, raw)
	}
	var res policyPublishResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("platform returned an unreadable publish response: %w", err)
	}
	if res.ReleaseID == "" {
		return nil, fmt.Errorf("platform reported success but named no release")
	}
	return &res, nil
}

// publishStatusError renders the platform's structured refusal in its own
// words — the remediation is written for the person who has to act on it.
func publishStatusError(platformURL string, status int, body []byte) error {
	var refusal struct {
		Error       string `json:"error"`
		Remediation string `json:"remediation"`
	}
	if json.Unmarshal(body, &refusal) == nil && refusal.Error != "" {
		if refusal.Remediation != "" {
			return fmt.Errorf("%s refused to publish (%s): %s", platformURL, refusal.Error, refusal.Remediation)
		}
		return fmt.Errorf("%s refused to publish: %s", platformURL, refusal.Error)
	}
	trimmed := strings.TrimSpace(string(body))
	if len(trimmed) > 512 {
		trimmed = trimmed[:512] + "…"
	}
	return fmt.Errorf("publish returned %d from %s: %s", status, platformURL, trimmed)
}
