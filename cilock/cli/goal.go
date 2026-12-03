// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/spf13/cobra"
)

// goalHTTPClient is the client the goal commands call the platform with. A
// package variable so a test can point it at a stub.
var goalHTTPClient = &http.Client{
	Timeout: 60 * time.Second,
	// A redirect is never followed: a 302 to a sign-in page would turn a
	// checkout POST into a GET of HTML and look like success.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// goalMaxBody bounds what a goal command reads back from the platform.
const goalMaxBody = 8 << 20

// GoalCmd is the work loop a goal prompt hands an agent, one command per step:
// read next, check out, heartbeat, release. Each call carries the bearer
// `cilock token` writes (the enrolled agent's, else your login), so the
// prompt never asks for a token by hand.
func GoalCmd() *cobra.Command {
	var g goalFlags
	cmd := &cobra.Command{
		Use:   "goal",
		Short: "Work a product's goal: read next, check out, heartbeat, release",
		Long: "The steps of the goal loop as commands. Each prints the platform's JSON answer to stdout.\n" +
			"A refusal exits 70 with the HTTP status and the platform's reason (409 held or expired,\n" +
			"403 person-only or missing scope, 503 try later) and still prints the answer.\n\n" +
			"The bearer is the one `cilock token` writes: the enrolled agent's, else your login.\n" +
			"For a person the product defaults to the one `cilock use` bound; an enrolled agent\n" +
			"names it with --product and sends its own tenant.\n\n" +
			"A checkout never closes an item: it closes when verified signed evidence lands.",
		DisableAutoGenTag: true,
	}
	cmd.PersistentFlags().StringVar(&g.platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	cmd.PersistentFlags().StringVar(&g.tenant, "tenant", "", "Tenant id (default: your session's; needed only when the credential spans several tenants)")
	cmd.PersistentFlags().StringVar(&g.product, goalProductKey, "", "Product id (default: the product `cilock use` bound)")
	cmd.AddCommand(goalNextCmd(&g), goalCheckoutCmd(&g), goalHeartbeatCmd(&g), goalReleaseCmd(&g))
	return cmd
}

// The names the goal commands share between a flag, a verb and the wire.
const (
	goalNextVerb    = "next"
	goalProductKey  = "product"
	goalSubjectFlag = "subject"
)

type goalFlags struct{ platformURL, tenant, product string }

// goalBody is the JSON body every checkout route reads
// (judge-api handlers_goal_checkout.go goalCheckoutBody); empty fields are
// left out.
type goalBody struct {
	Tenant  string `json:"tenant,omitempty"`
	Product string `json:"product"`
	Item    string `json:"item,omitempty"`
	Subject string `json:"subject,omitempty"`
	Note    string `json:"note,omitempty"`
	PR      string `json:"pr,omitempty"`
	Outcome string `json:"outcome,omitempty"`
}

// goalTarget is one command's call: the platform, the tenant and product, and
// the bearer, all settled from one choice of credential.
type goalTarget struct{ base, tenant, product, bearer string }

// resolve settles the identity once per command. An enrolled agent wins, as
// it does for `cilock token`: its bearer, its tenant (unless --tenant), and a
// product that must be named, since an agent carries none. Without one, the
// person's session gives the bearer, and its tenant and the product `cilock
// use` bound fill the flags left empty. A person's tenant is never sent with
// an agent's bearer, because both come from the same credential read.
func (g goalFlags) resolve() (goalTarget, error) {
	t := goalTarget{base: g.platformURL, tenant: g.tenant, product: g.product}
	if t.base == "" {
		t.base = config.DefaultPlatformURL
	}
	agent, err := auth.ResolveAgentCredential(t.base)
	if err != nil {
		return t, err
	}
	if agent != nil {
		err = t.fromAgent(agent)
	} else {
		err = t.fromSession()
	}
	if err != nil {
		return t, err
	}
	if t.product == "" {
		return t, fmt.Errorf("no product: pass --product <uuid>, or (as a person) bind one with `cilock use`")
	}
	t.base = auth.NormalizeURL(t.base)
	return t, nil
}

// fromAgent takes the bearer and the default tenant from the enrolled agent.
func (t *goalTarget) fromAgent(agent *auth.AgentCredential) error {
	bearer, err := bearerForAgent(t.base, agent)
	if err != nil {
		return err
	}
	t.bearer = bearer
	if t.tenant == "" {
		t.tenant = agent.TenantID
	}
	return nil
}

// fromSession takes the bearer, tenant and product from the person's session.
func (t *goalTarget) fromSession() error {
	res, err := auth.Resolve(t.base, auth.ForBearer)
	if err != nil {
		return err
	}
	if res == nil || res.Credential == nil || res.Token == "" {
		return errNotSignedIn(t.base)
	}
	t.bearer = res.Token
	if t.tenant == "" {
		t.tenant = res.TenantID
	}
	if t.product == "" {
		t.product = res.ProductID
	}
	return nil
}

func goalNextCmd(g *goalFlags) *cobra.Command {
	var exclude []string
	cmd := &cobra.Command{
		Use:     goalNextVerb,
		Example: "  cilock goal next --product <uuid>\n",
		Short:   "Read the next item for an agent (items[0]; none when the goal is done)",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			t, err := g.resolve()
			if err != nil {
				return err
			}
			q := url.Values{goalProductKey: {t.product}, goalNextVerb: {"1"}, "actor": {"agent"}}
			if t.tenant != "" {
				q.Set("tenant", t.tenant)
			}
			for _, id := range exclude {
				q.Add("exclude", id)
			}
			return goalCall(cmd.OutOrStdout(), t, http.MethodGet, "/api/goal?"+q.Encode(), nil, false)
		},
	}
	cmd.Flags().StringArrayVar(&exclude, "exclude", nil, "Skip this item id (repeat per id): one you abandoned this run, or a person's")
	return cmd
}

func goalCheckoutCmd(g *goalFlags) *cobra.Command {
	var subject, note string
	cmd := &cobra.Command{
		Use:     "checkout <item-id>",
		Example: "  cilock goal checkout <item-id> --product <uuid>\n",
		Short:   "Check an item out so other agents skip it; prints the checkout (its id)",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return goalPost(cmd.OutOrStdout(), *g, "/api/goal/checkout", goalBody{Item: args[0], Subject: subject, Note: note}, true)
		},
	}
	cmd.Flags().StringVar(&subject, goalSubjectFlag, "", "Take only this workload of the item")
	cmd.Flags().StringVar(&note, "note", "", "A note other agents and people see on the checkout")
	return cmd
}

func goalHeartbeatCmd(g *goalFlags) *cobra.Command {
	return &cobra.Command{
		Use:     "heartbeat <checkout-id>",
		Example: "  cilock goal heartbeat <checkout-id> --product <uuid>\n",
		Short:   "Renew a checkout's lease (every 30 minutes while you work)",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return goalPost(cmd.OutOrStdout(), *g, "/api/goal/checkout/"+url.PathEscape(args[0])+"/heartbeat", goalBody{}, false)
		},
	}
}

func goalReleaseCmd(g *goalFlags) *cobra.Command {
	var outcome, pr string
	cmd := &cobra.Command{
		Use:     "release <checkout-id>",
		Example: "  cilock goal release <checkout-id> --outcome done --product <uuid>\n",
		Short:   "Release a checkout: --outcome done, or abandoned",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if outcome != "done" && outcome != "abandoned" {
				return fmt.Errorf("--outcome is done or abandoned")
			}
			return goalPost(cmd.OutOrStdout(), *g, "/api/goal/checkout/"+url.PathEscape(args[0])+"/release", goalBody{Outcome: outcome, PR: pr}, false)
		},
	}
	cmd.Flags().StringVar(&outcome, "outcome", "", "done, or abandoned if you give up (required)")
	cmd.Flags().StringVar(&pr, "pr", "", "The change that did the work, for people reading the checkout")
	return cmd
}

// goalPost sends a checkout route its JSON body: tenant and product from the
// flags or the credential, plus the route's own fields. needID: the answer
// must carry the checkout's id.
func goalPost(out io.Writer, g goalFlags, path string, body goalBody, needID bool) error {
	t, err := g.resolve()
	if err != nil {
		return err
	}
	body.Tenant, body.Product = t.tenant, t.product
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return goalCall(out, t, http.MethodPost, path, raw, needID)
}

// goalCall makes one call with the target's bearer and prints the answer.
// A non-2xx answer is printed too (the loop reads the reason) and is an error
// naming the status. A 2xx answer counts only as the platform's own: a JSON
// object, and with needID one naming the checkout's id. A sign-in page a
// proxy serves with 200 is an error and is not printed.
func goalCall(out io.Writer, t goalTarget, method, path string, body []byte, needID bool) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, t.base+path, rd) //nolint:noctx // a CLI call bounded by goalHTTPClient's timeout
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+t.bearer)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := goalHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, t.base+strings.SplitN(path, "?", 2)[0], err)
	}
	defer func() { _ = resp.Body.Close() }()
	// One byte past the bound tells a full answer from a cut one; a cut
	// answer is never printed as if it were whole.
	answer, err := io.ReadAll(io.LimitReader(resp.Body, goalMaxBody+1))
	if err != nil {
		return fmt.Errorf("read the platform's answer: %w", err)
	}
	if len(answer) > goalMaxBody {
		return fmt.Errorf("the platform's answer (HTTP %d) is over %d bytes; nothing was printed", resp.StatusCode, goalMaxBody)
	}
	if resp.StatusCode/100 == 2 {
		if err := goalCheckAnswer(answer, resp.StatusCode, needID); err != nil {
			return err
		}
	}
	// A checkout the platform made but whose id was not written is lost to
	// the caller: a failed write is the command's failure.
	if len(answer) > 0 && answer[len(answer)-1] != '\n' {
		answer = append(answer, '\n')
	}
	if _, err := out.Write(answer); err != nil {
		return fmt.Errorf("write the platform's answer (HTTP %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, goalReason(answer))
	}
	return nil
}

// goalCheckAnswer accepts a 2xx answer only as the platform's own: a JSON
// object, and with needID one naming the checkout's id.
func goalCheckAnswer(answer []byte, status int, needID bool) error {
	var obj map[string]json.RawMessage
	if json.Unmarshal(answer, &obj) != nil || obj == nil {
		return fmt.Errorf("the answer (HTTP %d) is not the platform's JSON; a proxy or sign-in page may stand in front of it", status)
	}
	var id string
	if needID && (json.Unmarshal(obj["id"], &id) != nil || id == "") {
		return fmt.Errorf("the answer (HTTP %d) names no checkout id; no checkout is known to be held", status)
	}
	return nil
}

// goalReason is the platform's error text from a JSON refusal, else the
// status text alone; never the raw body twice.
func goalReason(answer []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(answer, &e) == nil && e.Error != "" {
		return e.Error
	}
	return "see the answer above"
}
