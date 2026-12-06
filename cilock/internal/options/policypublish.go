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

package options

// Package note — the platform policy-publish client.
//
// This is cilock's minimal GraphQL client for the TestifySec platform's policy
// surface. It exists for `cilock policy push` and `cilock policy bind`. It is
// deliberately a hand-rolled raw-POST client (the same shape as
// CreateOIDCCredential in trust.go) rather than a generated GraphQL stack — the
// public rookery module must not pull in a heavyweight gqlgen/codegen dependency
// for two mutations and a handful of lookups.
//
// Auth model: every call carries the stored session Bearer (Authorization:
// Bearer <token>). The server enforces scope:
//   - the DSSE upload to Archivista needs attestation:upload (the credential has it);
//   - createPolicyDefinition / createPolicyRelease need policy:publish;
//   - createPolicyBinding retains legacy policy:write.
// The client never enforces scope locally — it surfaces a clear, actionable
// error when the server rejects a call for a missing scope (see classifyGQLErr).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/cilock/internal/config"
)

// GraphQL variable and input-field names shared by the platform mutations in
// this package (policy publishing here, credential registration in trust.go).
// These are wire names the server defines — naming them once keeps the two
// files from drifting apart on a rename, and makes a schema change one edit
// rather than a hunt through map literals.
const (
	// gqlVarInput is the variables-map key every `mutation(...$input: XInput!)`
	// is invoked under.
	gqlVarInput = "input"
	// gqlFieldName is the `name` argument, used both as a lookup-query variable
	// and as an input field on create mutations.
	gqlFieldName = "name"
	// gqlFieldTenantID is the `tenantID` input field the schema requires on
	// every tenant-scoped create mutation.
	gqlFieldTenantID = "tenantID"
)

// PolicyClient is the minimal platform GraphQL client for policy publishing. It
// is constructed with a fully-resolved GraphQL endpoint URL (the caller resolves
// discovery → ${platform}/query) and the session bearer token.
type PolicyClient struct {
	GraphQLURL string
	Token      string
	// PlatformURL names the platform in the commands an error tells a person
	// to run, so a hint never sends them to the default platform instead.
	// Empty leaves --platform-url out.
	PlatformURL string
	// HTTPClient is the transport; nil uses a default 30s-timeout client.
	HTTPClient *http.Client
}

// gqlError mirrors a single GraphQL error entry.
type gqlError struct {
	Message    string `json:"message"`
	Extensions struct {
		Code string `json:"code"`
	} `json:"extensions"`
}

// CodePasskeyApprovalRequired is the extensions.code the platform answers
// createPolicyRelease with when no passkey approval of the DSSE is on record
// (judge #24908). The release can only be published through the passkey
// ceremony (`cilock policy publish`).
const CodePasskeyApprovalRequired = "PASSKEY_APPROVAL_REQUIRED"

// CodeGraphQLValidationFailed is the extensions.code gqlgen gives a document
// the server cannot validate, such as one naming a field an older platform
// does not have.
const CodeGraphQLValidationFailed = "GRAPHQL_VALIDATION_FAILED"

// platformCodedError carries the extensions.code of a GraphQL refusal beside
// the error text, so a caller branches on the platform's stable code rather
// than on its prose.
type platformCodedError struct {
	code string
	err  error
	// errors is how many GraphQL errors the response carried; code is the
	// first one's, so a caller reading code alone must know it was alone.
	errors int
}

func (e *platformCodedError) Error() string { return e.err.Error() }
func (e *platformCodedError) Unwrap() error { return e.err }

// onlyPlatformError reports whether err's chain holds a platform refusal that
// was the response's only GraphQL error, carrying code.
func onlyPlatformError(err error, code string) bool {
	var coded *platformCodedError
	return errors.As(err, &coded) && coded.errors == 1 && coded.code == code
}

// PlatformErrorCode returns the extensions.code the platform attached to the
// refusal in err's chain, or "" when it attached none.
func PlatformErrorCode(err error) string {
	var coded *platformCodedError
	if errors.As(err, &coded) {
		return coded.code
	}
	return ""
}

// post sends a raw GraphQL POST (query + variables), authenticated with the
// session bearer, and unmarshals the `data` field into out. A non-200 status or
// a non-empty `errors` array is turned into an error; scope/permission denials
// are rewritten by classifyGQLErr into an actionable remedy.
func (c *PolicyClient) post(ctx context.Context, query string, variables map[string]any, out any) error {
	if c.GraphQLURL == "" {
		return fmt.Errorf("no platform GraphQL endpoint resolved")
	}
	if c.Token == "" {
		return fmt.Errorf("no session token — run `cilock login` first")
	}
	// Refuse to attach the session bearer over cleartext to a non-loopback host
	// (#5997).
	if err := config.RequireSecurePlatformURL(c.GraphQLURL); err != nil {
		return err
	}

	body, err := json.Marshal(map[string]any{"query": query, "variables": variables})
	if err != nil {
		return fmt.Errorf("marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.GraphQLURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	// Refuse cross-origin / non-public redirects (#5987): a 30x would otherwise
	// resend Authorization: Bearer (and the request body) to the redirect target.
	if hc.CheckRedirect == nil {
		hc.CheckRedirect = config.SameOriginRedirect
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("platform request: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // best-effort cleanup

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20)) //nolint:errcheck // diagnostic
	return decodeGraphQLResponse(resp.StatusCode, raw, out)
}

// decodeGraphQLResponse turns a raw GraphQL HTTP response into an error, or
// unmarshals its `data` field into out. Split out of post so that function's
// cyclomatic complexity stays within the linter bound (#5987).
func decodeGraphQLResponse(status int, raw []byte, out any) error {
	var envelope struct {
		Data   json.RawMessage `json:"data"`
		Errors []gqlError      `json:"errors"`
	}
	if status != http.StatusOK {
		// gqlgen answers a document it cannot validate (a field this server
		// does not have) with 422 and a coded GraphQL error body. Keep the
		// code so a caller can tell "this platform has no such field" apart
		// from a refusal.
		if json.Unmarshal(raw, &envelope) == nil && len(envelope.Errors) > 0 {
			err := classifyGQLErr(status, gqlErrorMessages(envelope.Errors))
			if code := firstGQLErrorCode(envelope.Errors); code != "" {
				return &platformCodedError{code: code, err: err, errors: len(envelope.Errors)}
			}
			return err
		}
		return classifyGQLErr(status, strings.TrimSpace(string(raw)))
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	if len(envelope.Errors) > 0 {
		err := classifyGQLErr(http.StatusOK, gqlErrorMessages(envelope.Errors))
		code := firstGQLErrorCode(envelope.Errors)
		if code == "" {
			return err
		}
		return &platformCodedError{code: code, err: err, errors: len(envelope.Errors)}
	}
	if out != nil && len(envelope.Data) > 0 {
		if err := json.Unmarshal(envelope.Data, out); err != nil {
			return fmt.Errorf("decode data: %w", err)
		}
	}
	return nil
}

// missingEnvelopeError says a bound release has no stored policy envelope,
// and how to recover: re-publish under a new tag (the old one is taken), then
// bind that release, both on the platform verify asked (judge #25054).
func (c *PolicyClient) missingEnvelopeError(definition, tag, productID string) error {
	platform := ""
	if c.PlatformURL != "" {
		platform = " --platform-url " + ShellQuote(c.PlatformURL)
	}
	name := ShellQuote(definition)
	return fmt.Errorf("policy %q release %q has no stored policy envelope (missing dsse gitoid): publish it again under a new tag with `cilock policy publish -f <policy source> -d %s -t <new tag>%s`, then bind that release with `cilock policy bind -d %s -t <new tag> --product %s%s`, or pass -p",
		definition, tag, name, platform, name, ShellQuote(productID), platform)
}

// ShellQuote renders s as one shell word, for a command a person is told to
// paste. A definition name is tenant data: unquoted, a space splits it and
// $(...) or a backtick runs when the operator pastes the line. Double quotes
// (%q) do not stop either expansion. cli.shellQuote is this function.
//
// A plain s is one POSIX single-quoted word. An s holding a terminal control
// (an escape sequence, CR, NUL, an 8-bit control, a bidi override) or a byte
// that is not UTF-8 would drive the operator's terminal when printed, so it is
// written as $'...' with each such byte, and every quote and backslash, as
// \xHH (judge #25106). Nothing expands inside $'...'. A shell without it
// (an older dash) reads a literal $ and a single-quoted word holding no
// quote: still one inert word, though not the value. No argv can hold a NUL,
// so the pasted word stops there.
func ShellQuote(s string) string {
	if !hasTerminalControl(s) {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	var b strings.Builder
	b.WriteString("$'")
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1, isTerminalControl(r), r == '\\', r == '\'':
			// The quote and the backslash are hex too, so the body holds no
			// quote at all: a shell that reads it as a plain single-quoted
			// word cannot be ended early by one (judge #25106 review).
			for _, c := range []byte(s[i : i+size]) {
				fmt.Fprintf(&b, `\x%02x`, c)
			}
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	b.WriteByte('\'')
	return b.String()
}

// hasTerminalControl reports whether s, printed raw, carries a control a
// terminal acts on or a byte that is not UTF-8.
func hasTerminalControl(s string) bool {
	return !utf8.ValidString(s) || strings.IndexFunc(s, isTerminalControl) >= 0
}

// isTerminalControl is a C0 or C1 control, DEL, a line or paragraph
// separator, or a bidi control, which reorders what the operator reads.
func isTerminalControl(r rune) bool {
	return r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Bidi_Control, r)
}

// gqlErrorMessages joins the messages of errs.
func gqlErrorMessages(errs []gqlError) string {
	msgs := make([]string, 0, len(errs))
	for _, e := range errs {
		msgs = append(msgs, e.Message)
	}
	return strings.Join(msgs, "; ")
}

// firstGQLErrorCode is the first extensions.code among errs, or "".
func firstGQLErrorCode(errs []gqlError) string {
	for _, e := range errs {
		if e.Extensions.Code != "" {
			return e.Extensions.Code
		}
	}
	return ""
}

// classifyGQLErr turns a transport/GraphQL error into a user-actionable one. A
// scope/permission denial is the common, recoverable case: the session predates
// the purpose-specific policy grant, so the remedy is to re-authenticate. Everything else
// is passed through with its status for diagnosis.
func classifyGQLErr(status int, msg string) error {
	lower := strings.ToLower(msg)
	requiredScope := "policy:write"
	if strings.Contains(lower, "policy:publish") {
		requiredScope = "policy:publish"
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden ||
		strings.Contains(lower, "missing required scope") ||
		strings.Contains(lower, "policy:write") ||
		strings.Contains(lower, "policy:publish") ||
		strings.Contains(lower, "permission denied") ||
		strings.Contains(lower, "not authorized") {
		return fmt.Errorf("platform denied this operation (likely missing the %q scope): %s\n"+
			"Re-authenticate to pick up %s, then retry:\n\n"+
			"  cilock login", requiredScope, msg, requiredScope)
	}
	if status != http.StatusOK {
		return fmt.Errorf("platform returned %d: %s", status, msg)
	}
	return fmt.Errorf("platform rejected request: %s", msg)
}

// --- queries: resolve-by-name / resolve-by-gitoid ---

const dsseByGitoidQuery = `query CilockDsseByGitoid($gitoid: String!) {
  dsses(first: 1, where: {gitoidSha256: $gitoid}) {
    edges { node { id gitoidSha256 } }
  }
}`

// ResolveDsseIDByGitoid finds the platform Dsse record id (a UUID) for an
// uploaded envelope's gitoid. The gitoid that the Archivista upload returns is
// NOT the Dsse edge id — createPolicyRelease.dsseID wants the ent record id, so
// the gitoid must be resolved to it here. Returns "" (no error) when no Dsse
// matches yet, so the caller can surface a clear message.
func (c *PolicyClient) ResolveDsseIDByGitoid(ctx context.Context, gitoid string) (string, error) {
	var out struct {
		Dsses struct {
			Edges []struct {
				Node struct {
					ID           string `json:"id"`
					GitoidSha256 string `json:"gitoidSha256"`
				} `json:"node"`
			} `json:"edges"`
		} `json:"dsses"`
	}
	if err := c.post(ctx, dsseByGitoidQuery, map[string]any{"gitoid": gitoid}, &out); err != nil {
		return "", fmt.Errorf("resolve dsse by gitoid: %w", err)
	}
	if len(out.Dsses.Edges) == 0 {
		return "", nil
	}
	return out.Dsses.Edges[0].Node.ID, nil
}

const policyDefinitionByNameQuery = `query CilockPolicyDefByName($name: String!) {
  policyDefinitions(first: 1, where: {name: $name}) {
    edges { node { id name } }
  }
}`

// PolicyDefinitionRef is the slice of a PolicyDefinition the publish flow needs.
type PolicyDefinitionRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ResolvePolicyDefinitionByName returns the definition with the exact name, or
// nil (no error) when none exists — the create-if-missing seam for `push`.
func (c *PolicyClient) ResolvePolicyDefinitionByName(ctx context.Context, name string) (*PolicyDefinitionRef, error) {
	var out struct {
		PolicyDefinitions struct {
			Edges []struct {
				Node PolicyDefinitionRef `json:"node"`
			} `json:"edges"`
		} `json:"policyDefinitions"`
	}
	if err := c.post(ctx, policyDefinitionByNameQuery, map[string]any{gqlFieldName: name}, &out); err != nil {
		return nil, fmt.Errorf("resolve policy definition %q: %w", name, err)
	}
	if len(out.PolicyDefinitions.Edges) == 0 {
		return nil, nil
	}
	node := out.PolicyDefinitions.Edges[0].Node
	return &node, nil
}

const productByNameQuery = `query CilockProductByName($name: String!) {
  products(first: 2, where: {name: $name}) {
    edges { node { id name } }
  }
}`

const productByIDQuery = `query CilockProductByID($id: ID!) {
  products(first: 1, where: {id: $id}) {
    edges { node { id name } }
  }
}`

// ProductRef is the slice of a Product the bind flow needs.
type ProductRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ResolveProduct resolves a product by id first (when the argument is a valid
// platform id) and falls back to an exact-name lookup. An ambiguous name (more
// than one match) is an error — binding the wrong product is worse than asking
// the user to pass the id.
func (c *PolicyClient) ResolveProduct(ctx context.Context, idOrName string) (*ProductRef, error) {
	// Try id first — a productByID lookup is exact and cheap. A malformed id
	// surfaces as a platform error, which we treat as a miss and retry by name.
	if ref, err := c.productByID(ctx, idOrName); err == nil && ref != nil {
		return ref, nil
	}
	var out struct {
		Products struct {
			Edges []struct {
				Node ProductRef `json:"node"`
			} `json:"edges"`
		} `json:"products"`
	}
	if err := c.post(ctx, productByNameQuery, map[string]any{gqlFieldName: idOrName}, &out); err != nil {
		return nil, fmt.Errorf("resolve product %q: %w", idOrName, err)
	}
	switch len(out.Products.Edges) {
	case 0:
		return nil, c.productNotFoundError(ctx, idOrName)
	case 1:
		node := out.Products.Edges[0].Node
		return &node, nil
	default:
		return nil, fmt.Errorf("multiple products match name %q — pass the product id to disambiguate", idOrName)
	}
}

// productByID resolves a product by id, or nil (no error) on a miss.
func (c *PolicyClient) productByID(ctx context.Context, id string) (*ProductRef, error) {
	var out struct {
		Products struct {
			Edges []struct {
				Node ProductRef `json:"node"`
			} `json:"edges"`
		} `json:"products"`
	}
	if err := c.post(ctx, productByIDQuery, map[string]any{"id": id}, &out); err != nil {
		return nil, err
	}
	if len(out.Products.Edges) == 0 {
		return nil, nil
	}
	node := out.Products.Edges[0].Node
	return &node, nil
}

// --- explaining a failed product lookup (#7566) ---
//
// The not-found error above names a remedy -- "pass the product id or exact
// name" -- that cilock gives the user no way to obtain: there is no
// product-listing subcommand, and the only product queries are byte-exact by
// name and by id. So the failure path lists the candidates itself.
//
// Resolution stays exact. Nothing below loosens the lookup; it only explains a
// failure that has already happened.

// productListCap bounds how many products a failed lookup will name. A tenant
// with hundreds of products must not turn one bad --product into hundreds of
// terminal lines. Whatever the cap hides is stated exactly as "... and N more"
// (see remainder), never left to be inferred from the truncated page.
const productListCap = 20

// productNearCap bounds the close-match block for the same reason. A close
// match is normally one row; five is already generous.
const productNearCap = 5

// productListQuery fetches a bounded page of every product the session can see,
// with the connection totalCount so a truncation can be stated exactly rather
// than implied by the page length.
//
// Tenant scoping: this passes no tenant argument, and cannot. The platform
// scopes every product query server-side from the session viewer
// (judge-api/rule/tenant_filter_gen.go, `case *ent.ProductQuery`, which applies
// the visibility-aware tenant predicate to the ent query -- and so to totalCount
// as well). That is the same and only scoping productByNameQuery and
// productByIDQuery above rely on, so this listing can reach nothing those two
// could not already reach.
const productListQuery = `query CilockProductList($first: Int!) {
  products(first: $first) {
    totalCount
    edges { node { id name } }
  }
}`

// productNearQuery finds the products whose name matches the request
// case-insensitively, for the close-match hint.
//
// It is deliberately a second round trip rather than a second alias on
// productListQuery. GraphQL validates a document as a whole, so an alias using
// `nameEqualFold` against a platform that does not offer that predicate would
// take the plain list down with it -- and the plain list is the answer the user
// actually needs. The hint must not be able to cost them the listing.
const productNearQuery = `query CilockProductNear($near: String!, $first: Int!) {
  products(first: $first, where: {nameEqualFold: $near}) {
    totalCount
    edges { node { id name } }
  }
}`

// productPage is one products connection: a bounded page of edges plus the
// total the connection holds behind it.
type productPage struct {
	TotalCount int `json:"totalCount"`
	Edges      []struct {
		Node ProductRef `json:"node"`
	} `json:"edges"`
}

// nodes returns at most limit refs from the page. The server-side `first` is
// the primary cap; this enforces it locally too, so a server that ignores
// `first` cannot flood a terminal.
func (p productPage) nodes(limit int) []ProductRef {
	refs := make([]ProductRef, 0, min(len(p.Edges), limit))
	for _, e := range p.Edges[:min(len(p.Edges), limit)] {
		refs = append(refs, e.Node)
	}
	return refs
}

// remainder is how many products the connection holds beyond the shown rows. It
// takes the larger of the reported total and the page actually returned, so a
// server that under-reports totalCount cannot make a truncated list look
// complete -- a cap that silently feeds an exact-looking list is the bug.
func (p productPage) remainder(shown int) int {
	total := max(p.TotalCount, len(p.Edges))
	if total <= shown {
		return 0
	}
	return total - shown
}

// listProducts fetches the bounded page of products the session can see.
func (c *PolicyClient) listProducts(ctx context.Context) (productPage, error) {
	var out struct {
		Products productPage `json:"products"`
	}
	if err := c.post(ctx, productListQuery, map[string]any{gqlVarFirst: productListCap}, &out); err != nil {
		return productPage{}, err
	}
	return out.Products, nil
}

// nearProducts fetches the case-insensitive matches for the close-match hint.
// The lookup is made on the trimmed request: an argument with stray surrounding
// whitespace must still find its near miss.
func (c *PolicyClient) nearProducts(ctx context.Context, requested string) (productPage, error) {
	var out struct {
		Products productPage `json:"products"`
	}
	vars := map[string]any{
		"near":      strings.TrimSpace(requested),
		gqlVarFirst: productNearCap,
	}
	if err := c.post(ctx, productNearQuery, vars, &out); err != nil {
		return productPage{}, err
	}
	return out.Products, nil
}

// productNotFoundError renders the "no product found" failure with the products
// the session can actually bind to, so the remedy the message names is
// obtainable from the message itself.
//
// This costs up to two extra round trips, both on an already-failing path.
// They are best effort: when the listing fails the user still gets the original
// not-found error, with the listing failure noted rather than swallowed into a
// misleading success and never replacing the real error.
func (c *PolicyClient) productNotFoundError(ctx context.Context, requested string) error {
	lines := []string{fmt.Sprintf("no product found matching %q (pass the product id or exact name)", requested)}

	all, err := c.listProducts(ctx)
	if err != nil {
		lines = append(lines, fmt.Sprintf("(could not list products: %v)", err))
		return errors.New(strings.Join(lines, "\n"))
	}

	// The close-match hint is additive: it is fetched after the listing and a
	// failure here drops the hint, never the list. Its absence is not a claim
	// that there are no close matches -- it also reads that way when there
	// genuinely are none -- so a dropped hint asserts nothing false, and the
	// authoritative answer is the list printed below it either way.
	if near, nerr := c.nearProducts(ctx, requested); nerr == nil {
		if rows := productNearMatchLines(requested, near); len(rows) > 0 {
			lines = append(lines, "close matches (name matching is exact - case and surrounding spaces count):")
			lines = append(lines, rows...)
		}
	}
	lines = append(lines, availableProductLines(all)...)
	return errors.New(strings.Join(lines, "\n"))
}

// productNearMatchLines renders the close-match block. Every row the server
// returned is re-checked here against the request: a row that does not actually
// differ only by case or surrounding whitespace is dropped rather than repeated
// back to the user as a "close match".
func productNearMatchLines(requested string, near productPage) []string {
	want := strings.TrimSpace(requested)
	if want == "" {
		return nil
	}
	fetched := near.nodes(productNearCap)
	matches := make([]ProductRef, 0, len(fetched))
	for _, ref := range fetched {
		if strings.EqualFold(strings.TrimSpace(ref.Name), want) {
			matches = append(matches, ref)
		}
	}
	if len(matches) == 0 {
		return nil
	}
	rows := productRows(matches)
	// The remainder counts what was not fetched, so a row dropped above cannot
	// inflate it.
	if n := near.remainder(len(fetched)); n > 0 {
		rows = append(rows, fmt.Sprintf("  ... and %d more", n))
	}
	return rows
}

// availableProductLines renders the "available products" block, or says plainly
// that there are none.
func availableProductLines(all productPage) []string {
	shown := all.nodes(productListCap)
	if len(shown) == 0 {
		if n := all.remainder(0); n > 0 {
			return []string{fmt.Sprintf("(%d products are visible to this session, but the platform listed none)", n)}
		}
		return []string{"no products are visible to this session"}
	}
	lines := append([]string{"available products:"}, productRows(shown)...)
	if n := all.remainder(len(shown)); n > 0 {
		lines = append(lines, fmt.Sprintf("  ... and %d more", n))
	}
	return lines
}

// productRows renders "  <name>  <id>" rows with the names in a common column.
// The pad is capped so one pathologically long name cannot push every id off the
// right edge of a terminal.
//
// Rows are sorted by name here rather than by the server. Which page comes back
// is already deterministic -- the platform's default product order is id
// ascending (judge-api/ent/generated/gql_pagination.go, DefaultProductOrder) --
// but id order tells a reader nothing, and the connection exposes no NAME field
// to order by (ProductOrderField is ID / CREATED_AT / UPDATED_AT / DELETED_AT).
// So the page is stable, and this makes it scannable. What it cannot do is
// reach a product in the "... and N more" tail; that wants a real listing
// command, tracked separately.
func productRows(refs []ProductRef) []string {
	const maxPad = 40
	sorted := slices.Clone(refs)
	slices.SortStableFunc(sorted, func(a, b ProductRef) int {
		// Case-insensitive first so "Api" and "api" sort together, then exact
		// name and id so the order is total rather than merely close.
		if n := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); n != 0 {
			return n
		}
		if n := strings.Compare(a.Name, b.Name); n != 0 {
			return n
		}
		return strings.Compare(a.ID, b.ID)
	})
	names := make([]string, len(sorted))
	width := 0
	for i, ref := range sorted {
		names[i] = terminalSafeField(ref.Name)
		width = max(width, utf8.RuneCountInString(names[i]))
	}
	width = min(width, maxPad)
	rows := make([]string, 0, len(sorted))
	for i, ref := range sorted {
		rows = append(rows, fmt.Sprintf("  %-*s  %s", width, names[i], terminalSafeField(ref.ID)))
	}
	return rows
}

// terminalSafeField renders a server-supplied string for a terminal. A product name
// is untrusted text: a newline in it would forge a row in the listing above and
// an ANSI escape would rewrite the screen, so anything not fully printable is
// rendered escaped rather than pasted through.
func terminalSafeField(s string) string {
	if s == "" {
		return `""`
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return strconv.Quote(s)
		}
	}
	return s
}

const policyReleaseByTagQuery = `query CilockReleaseByTag($defID: ID!, $tag: String!) {
  policyReleases(first: 1, where: {tag: $tag, hasPolicyDefinitionWith: [{id: $defID}]}) {
    edges { node { id tag } }
  }
}`

// PolicyReleaseRef is the slice of a PolicyRelease the bind flow needs.
type PolicyReleaseRef struct {
	ID  string `json:"id"`
	Tag string `json:"tag"`
}

// ResolveReleaseByTag returns the release under definitionID with the given tag,
// or nil (no error) when none exists.
func (c *PolicyClient) ResolveReleaseByTag(ctx context.Context, definitionID, tag string) (*PolicyReleaseRef, error) {
	node, err := c.queryFirstRelease(ctx, policyReleaseByTagQuery, map[string]any{"defID": definitionID, "tag": tag}, fmt.Sprintf("resolve release tag %q", tag))
	if err != nil || node == nil {
		return nil, err
	}
	return &PolicyReleaseRef{ID: node.ID, Tag: node.Tag}, nil
}

// queryFirstRelease runs a policyReleases query expected to select at most one
// release (first: 1) and returns its node, or nil (no error) on a miss. Shared
// by the tag lookup and the bound-policy latest-release fallback so the
// edges-unwrap plumbing lives in exactly one place.
func (c *PolicyClient) queryFirstRelease(ctx context.Context, query string, vars map[string]any, errCtx string) (*boundReleaseNode, error) {
	var out struct {
		PolicyReleases struct {
			Edges []struct {
				Node boundReleaseNode `json:"node"`
			} `json:"edges"`
		} `json:"policyReleases"`
	}
	if err := c.post(ctx, query, vars, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", errCtx, err)
	}
	if len(out.PolicyReleases.Edges) == 0 {
		return nil, nil
	}
	node := out.PolicyReleases.Edges[0].Node
	return &node, nil
}

const policyBindingsByProductQuery = `query CilockBoundPolicies($productID: ID!) {
  policyBindings(first: 10, where: {hasProductWith: [{id: $productID}]}) {
    edges { node {
      id
      createdAt
      createdBy { name email }
      policyDefinition { id name }
      policyRelease { id tag dsse { gitoidSha256 } }
    } }
  }
}`

const latestReleaseForDefinitionQuery = `query CilockLatestRelease($defID: ID!) {
  policyReleases(first: 1, where: {hasPolicyDefinitionWith: [{id: $defID}]}, orderBy: {field: CREATED_AT, direction: DESC}) {
    edges { node { id tag dsse { gitoidSha256 } } }
  }
}`

// BoundPolicy is a product's platform policy binding resolved to the point a
// verify can consume it: the policy envelope's Archivista gitoid plus the
// provenance a user needs to see WHICH policy their flagless verify trusted
// and who put it there.
type BoundPolicy struct {
	BindingID      string // policy binding id — the handle the platform verify door is addressed by
	DefinitionName string
	ReleaseTag     string
	Gitoid         string // Archivista gitoid (sha256) of the signed policy DSSE
	BoundBy        string // name/email of the user who created the binding
	BoundAt        string // RFC3339 creation time of the binding
}

// boundReleaseNode mirrors a policyRelease node carrying its policy envelope
// gitoid, shared by the binding query and the latest-release fallback.
type boundReleaseNode struct {
	ID   string `json:"id"`
	Tag  string `json:"tag"`
	Dsse *struct {
		GitoidSha256 string `json:"gitoidSha256"`
	} `json:"dsse"`
}

// boundPolicyNode mirrors the policyBindings edge node shape.
type boundPolicyNode struct {
	ID        string `json:"id"`
	CreatedAt string `json:"createdAt"`
	CreatedBy *struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	} `json:"createdBy"`
	PolicyDefinition *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"policyDefinition"`
	PolicyRelease *boundReleaseNode `json:"policyRelease"`
}

// binder renders the binding's creator for the provenance line, falling back
// to "unknown" so the line never silently omits the who.
func (n *boundPolicyNode) binder() string {
	if n.CreatedBy == nil {
		return "unknown"
	}
	switch {
	case n.CreatedBy.Name != "" && n.CreatedBy.Email != "":
		return fmt.Sprintf("%s <%s>", n.CreatedBy.Name, n.CreatedBy.Email)
	case n.CreatedBy.Email != "":
		return n.CreatedBy.Email
	case n.CreatedBy.Name != "":
		return n.CreatedBy.Name
	default:
		return "unknown"
	}
}

// ResolveBoundPolicy resolves the policy bound to a product: the binding's
// pinned release when one is set, else the bound definition's latest release.
// Fail-closed on ambiguity: more than one binding is an error naming the bound
// definitions (verifying under a silently-picked policy is worse than asking),
// and a binding whose definition has no published release is an error naming
// the fix. Returns nil (no error) when the product has no binding at all so
// the caller owns that message.
func (c *PolicyClient) ResolveBoundPolicy(ctx context.Context, productID string) (*BoundPolicy, error) {
	var out struct {
		PolicyBindings struct {
			Edges []struct {
				Node boundPolicyNode `json:"node"`
			} `json:"edges"`
		} `json:"policyBindings"`
	}
	if err := c.post(ctx, policyBindingsByProductQuery, map[string]any{gqlVarProductID: productID}, &out); err != nil {
		return nil, fmt.Errorf("resolve bound policy for product %s: %w", productID, err)
	}
	edges := out.PolicyBindings.Edges
	if len(edges) == 0 {
		return nil, nil
	}
	if len(edges) > 1 {
		names := make([]string, 0, len(edges))
		for _, e := range edges {
			if e.Node.PolicyDefinition != nil {
				names = append(names, e.Node.PolicyDefinition.Name)
			} else {
				names = append(names, e.Node.ID)
			}
		}
		return nil, fmt.Errorf("product has %d policy bindings (%s): a local verify (--client) checks one policy and cannot pick one for you; drop --client to have the platform verify every binding, or pass -p with the policy to verify against", len(edges), strings.Join(names, ", "))
	}
	node := edges[0].Node
	bp := &BoundPolicy{BindingID: node.ID, BoundBy: node.binder(), BoundAt: node.CreatedAt}
	if node.PolicyDefinition != nil {
		bp.DefinitionName = node.PolicyDefinition.Name
	}
	rel := node.PolicyRelease
	if rel == nil {
		// Binding pins no release: the definition's latest release applies
		// (mirrors how `cilock policy bind` documents an unpinned binding).
		if node.PolicyDefinition == nil {
			return nil, fmt.Errorf("policy binding %s has neither a pinned release nor a definition — re-bind with `cilock policy bind`", node.ID)
		}
		latest, err := c.latestReleaseForDefinition(ctx, node.PolicyDefinition.ID)
		if err != nil {
			return nil, err
		}
		if latest == nil {
			return nil, fmt.Errorf("policy %q is bound to this product but has no published release — publish one with `cilock policy publish`, or pass -p", bp.DefinitionName)
		}
		rel = latest
	}
	bp.ReleaseTag = rel.Tag
	if rel.Dsse == nil || rel.Dsse.GitoidSha256 == "" {
		return nil, c.missingEnvelopeError(bp.DefinitionName, rel.Tag, productID)
	}
	bp.Gitoid = rel.Dsse.GitoidSha256
	return bp, nil
}

// latestReleaseForDefinition returns the newest release under a definition, or
// nil (no error) when the definition has none.
func (c *PolicyClient) latestReleaseForDefinition(ctx context.Context, definitionID string) (*boundReleaseNode, error) {
	return c.queryFirstRelease(ctx, latestReleaseForDefinitionQuery, map[string]any{"defID": definitionID}, fmt.Sprintf("resolve latest release for definition %s", definitionID))
}

// --- mutations ---

const createPolicyDefinitionMutation = `mutation CilockCreatePolicyDef($input: CreatePolicyDefinitionInput!) {
  createPolicyDefinition(input: $input) { id name }
}`

// CreatePolicyDefinition creates a PolicyDefinition and returns its id. tenantID
// is required by the schema; name+description are required. isActive defaults to
// true so a freshly published policy is usable without a follow-up update.
func (c *PolicyClient) CreatePolicyDefinition(ctx context.Context, tenantID, name, description string) (*PolicyDefinitionRef, error) {
	if description == "" {
		description = "Published via cilock policy push"
	}
	input := map[string]any{
		gqlFieldTenantID: tenantID,
		gqlFieldName:     name,
		"description":    description,
		"isActive":       true,
	}
	var out struct {
		CreatePolicyDefinition PolicyDefinitionRef `json:"createPolicyDefinition"`
	}
	if err := c.post(ctx, createPolicyDefinitionMutation, map[string]any{gqlVarInput: input}, &out); err != nil {
		return nil, fmt.Errorf("create policy definition %q: %w", name, err)
	}
	if out.CreatePolicyDefinition.ID == "" {
		return nil, fmt.Errorf("platform returned no policy definition id")
	}
	return &PolicyDefinitionRef{ID: out.CreatePolicyDefinition.ID, Name: out.CreatePolicyDefinition.Name}, nil
}

const checkPolicyReleaseQuery = `query CilockCheckPolicyRelease($tenantID: ID!, $dsseID: ID!) {
  checkPolicyRelease(tenantID: $tenantID, dsseID: $dsseID)
}`

// CheckPolicyRelease asks the platform whether createPolicyRelease would
// accept dsseID as a release in tenantID, writing nothing (judge #25054).
// supported is false, with a nil error, when the platform predates the check;
// a refusal is the error createPolicyRelease would return, its code intact.
func (c *PolicyClient) CheckPolicyRelease(ctx context.Context, tenantID, dsseID string) (supported bool, err error) {
	var out struct {
		CheckPolicyRelease bool `json:"checkPolicyRelease"`
	}
	err = c.post(ctx, checkPolicyReleaseQuery, map[string]any{gqlFieldTenantID: tenantID, "dsseID": dsseID}, &out)
	// Only an unknown checkPolicyRelease field means the platform predates the
	// check. Any other validation failure is a refusal like the rest, and so
	// is that error beside any other: the code is the first error's, and the
	// message search spans them all (judge #25106).
	if onlyPlatformError(err, CodeGraphQLValidationFailed) &&
		strings.Contains(err.Error(), `Cannot query field "checkPolicyRelease" on type "Query"`) {
		return false, nil
	}
	if err != nil {
		return true, fmt.Errorf("check policy release: %w", err)
	}
	if !out.CheckPolicyRelease {
		return true, fmt.Errorf("check policy release: the platform answered neither yes nor a refusal")
	}
	return true, nil
}

const createPolicyReleaseMutation = `mutation CilockCreatePolicyRelease($input: CreatePolicyReleaseInput!) {
  createPolicyRelease(input: $input) { id tag }
}`

// CreatePolicyRelease creates a PolicyRelease pinning a definition to a DSSE
// (the uploaded signed policy, resolved to its Dsse edge id) under a tag.
// tenantID and tag are required by the schema; policyDefinitionID + dsseID are
// the edges that make the release point at the published policy.
func (c *PolicyClient) CreatePolicyRelease(ctx context.Context, tenantID, definitionID, dsseID, tag string) (*PolicyReleaseRef, error) {
	input := map[string]any{
		gqlFieldTenantID:     tenantID,
		"tag":                tag,
		"policyDefinitionID": definitionID,
		"dsseID":             dsseID,
	}
	var out struct {
		CreatePolicyRelease PolicyReleaseRef `json:"createPolicyRelease"`
	}
	if err := c.post(ctx, createPolicyReleaseMutation, map[string]any{gqlVarInput: input}, &out); err != nil {
		return nil, fmt.Errorf("create policy release %q: %w", tag, err)
	}
	if out.CreatePolicyRelease.ID == "" {
		return nil, fmt.Errorf("platform returned no policy release id")
	}
	return &PolicyReleaseRef{ID: out.CreatePolicyRelease.ID, Tag: out.CreatePolicyRelease.Tag}, nil
}

const createPolicyBindingMutation = `mutation CilockCreatePolicyBinding($input: CreatePolicyBindingInput!) {
  createPolicyBinding(input: $input) {
    id
    policyDefinition { id name }
    policyRelease { id tag }
    product { id name }
  }
}`

// PolicyBindingResult is the slice of a created binding the bind flow reports.
type PolicyBindingResult struct {
	ID               string               `json:"id"`
	PolicyDefinition *PolicyDefinitionRef `json:"policyDefinition"`
	PolicyRelease    *PolicyReleaseRef    `json:"policyRelease"`
	Product          *ProductRef          `json:"product"`
}

// CreatePolicyBinding binds a definition (and optionally a specific release) to a
// product. tenantID is required by the schema; the edge ids select what is being
// bound. releaseID may be empty (bind the definition, latest release applies).
func (c *PolicyClient) CreatePolicyBinding(ctx context.Context, tenantID, definitionID, releaseID, productID string) (*PolicyBindingResult, error) {
	input := map[string]any{
		gqlFieldTenantID:     tenantID,
		"policyDefinitionID": definitionID,
		gqlVarProductID:      productID,
	}
	if releaseID != "" {
		input["policyReleaseID"] = releaseID
	}
	var out struct {
		CreatePolicyBinding PolicyBindingResult `json:"createPolicyBinding"`
	}
	if err := c.post(ctx, createPolicyBindingMutation, map[string]any{gqlVarInput: input}, &out); err != nil {
		return nil, fmt.Errorf("create policy binding: %w", err)
	}
	if out.CreatePolicyBinding.ID == "" {
		return nil, fmt.Errorf("platform returned no policy binding id")
	}
	return &out.CreatePolicyBinding, nil
}
