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

// Read-only views of what was published and what is bound, for
// `cilock policy releases` and `cilock policy bindings pushgate`. Both are
// plain GraphQL reads on the session bearer; the platform scopes every
// policyReleases / policyBindings query to the viewer's tenant server-side.

import (
	"context"
	"fmt"
	"strings"
)

// readListCap bounds one read. A definition with more releases, or a
// repository with more bindings, is reported as truncated by the caller
// (TotalCount > len(rows)) rather than silently cut.
const readListCap = 100

const policyReleasesByDefinitionQuery = `query CilockPolicyReleases($name: String!, $first: Int!) {
  policyReleases(first: $first, where: {hasPolicyDefinitionWith: [{name: $name}]}, orderBy: {field: CREATED_AT, direction: DESC}) {
    totalCount
    edges { node {
      id
      tag
      createdAt
      provenance
      user { email }
      createdBy { email }
      dsse { gitoidSha256 payloadType payloadDigests { algorithm value } }
    } }
  }
}`

// PolicyReleaseRow is one published release as `policy releases` shows it.
type PolicyReleaseRow struct {
	ID        string
	Tag       string
	CreatedAt string
	// Provenance is the platform's record of the human approval that made the
	// release: "approval:<id>", "ceremony:<id>", or "" when none is on record.
	Provenance string
	// Publisher is the user the release is attributed to (the approver for
	// releases created by `cilock policy publish`).
	Publisher   string
	PayloadType string
	// PolicySHA256 is the sha256 of the signed policy payload: the same value
	// `cilock policy publish` reports as policy_sha256.
	PolicySHA256 string
	Gitoid       string
}

// ListPolicyReleases returns the releases under the definition with this
// exact name, newest first, and the platform's total count.
func (c *PolicyClient) ListPolicyReleases(ctx context.Context, definition string) ([]PolicyReleaseRow, int, error) {
	var out struct {
		PolicyReleases struct {
			TotalCount int `json:"totalCount"`
			Edges      []struct {
				Node struct {
					ID         string  `json:"id"`
					Tag        string  `json:"tag"`
					CreatedAt  string  `json:"createdAt"`
					Provenance *string `json:"provenance"`
					User       *struct {
						Email string `json:"email"`
					} `json:"user"`
					CreatedBy *struct {
						Email string `json:"email"`
					} `json:"createdBy"`
					Dsse *struct {
						GitoidSha256   string `json:"gitoidSha256"`
						PayloadType    string `json:"payloadType"`
						PayloadDigests []struct {
							Algorithm string `json:"algorithm"`
							Value     string `json:"value"`
						} `json:"payloadDigests"`
					} `json:"dsse"`
				} `json:"node"`
			} `json:"edges"`
		} `json:"policyReleases"`
	}
	vars := map[string]any{gqlFieldName: definition, gqlVarFirst: readListCap}
	if err := c.post(ctx, policyReleasesByDefinitionQuery, vars, &out); err != nil {
		return nil, 0, fmt.Errorf("list releases of %q: %w", definition, err)
	}
	rows := make([]PolicyReleaseRow, 0, len(out.PolicyReleases.Edges))
	for _, e := range out.PolicyReleases.Edges {
		n := e.Node
		r := PolicyReleaseRow{ID: n.ID, Tag: n.Tag, CreatedAt: n.CreatedAt}
		if n.Provenance != nil {
			r.Provenance = *n.Provenance
		}
		switch {
		case n.User != nil && n.User.Email != "":
			r.Publisher = n.User.Email
		case n.CreatedBy != nil && n.CreatedBy.Email != "":
			r.Publisher = n.CreatedBy.Email
		}
		if n.Dsse != nil {
			r.Gitoid, r.PayloadType = n.Dsse.GitoidSha256, n.Dsse.PayloadType
			for _, d := range n.Dsse.PayloadDigests {
				if strings.EqualFold(d.Algorithm, "sha256") {
					r.PolicySHA256 = d.Value
				}
			}
		}
		rows = append(rows, r)
	}
	return rows, out.PolicyReleases.TotalCount, nil
}

// repositoryBindingsQuery selects every PolicyBinding that applies to one
// repository: those scoped to it, and the product-wide ones (no repository
// edge) on a product that contains it. That is the union the platform's
// repository resolver takes; it matches the repository by URL, both with and
// without ".git", case-insensitively.
const repositoryBindingsQuery = `query CilockRepositoryBindings($u1: String!, $u2: String!, $first: Int!) {
  policyBindings(first: $first, orderBy: {field: CREATED_AT, direction: DESC}, where: {or: [
    {hasProductRepositoryWith: [{or: [{urlEqualFold: $u1}, {urlEqualFold: $u2}]}]},
    {hasProductRepository: false, hasProductWith: [{hasProductRepositoriesWith: [{or: [{urlEqualFold: $u1}, {urlEqualFold: $u2}]}]}]}
  ]}) {
    totalCount
    edges { node {
      id
      createdAt
      activatedAt
      mode
      policyDefinition { name }
      policyRelease { id tag }
      product { id name }
      productRepository { url }
    } }
  }
}`

// RepositoryBindingRow is one platform PolicyBinding that applies to a
// repository.
type RepositoryBindingRow struct {
	ID          string
	CreatedAt   string
	ActivatedAt string // "" when no human has activated it
	Mode        string // "warn", "block", or "" (unset; judged as block)
	Definition  string
	ReleaseID   string
	ReleaseTag  string
	ProductID   string
	ProductName string
	// RepositoryURL is set for a binding scoped to the repository and empty
	// for a product-wide one.
	RepositoryURL string
}

// ListRepositoryBindings returns the platform PolicyBindings that apply to
// github.com/<owner>/<name>, newest first, and the platform's total count.
func (c *PolicyClient) ListRepositoryBindings(ctx context.Context, route string) ([]RepositoryBindingRow, int, error) {
	u := "https://" + route
	var out struct {
		PolicyBindings struct {
			TotalCount int `json:"totalCount"`
			Edges      []struct {
				Node struct {
					ID               string  `json:"id"`
					CreatedAt        string  `json:"createdAt"`
					ActivatedAt      *string `json:"activatedAt"`
					Mode             *string `json:"mode"`
					PolicyDefinition *struct {
						Name string `json:"name"`
					} `json:"policyDefinition"`
					PolicyRelease *struct {
						ID  string `json:"id"`
						Tag string `json:"tag"`
					} `json:"policyRelease"`
					Product *struct {
						ID   string `json:"id"`
						Name string `json:"name"`
					} `json:"product"`
					ProductRepository *struct {
						URL string `json:"url"`
					} `json:"productRepository"`
				} `json:"node"`
			} `json:"edges"`
		} `json:"policyBindings"`
	}
	vars := map[string]any{"u1": u, "u2": u + ".git", gqlVarFirst: readListCap}
	if err := c.post(ctx, repositoryBindingsQuery, vars, &out); err != nil {
		return nil, 0, fmt.Errorf("list policy bindings for %s: %w", route, err)
	}
	rows := make([]RepositoryBindingRow, 0, len(out.PolicyBindings.Edges))
	for _, e := range out.PolicyBindings.Edges {
		n := e.Node
		r := RepositoryBindingRow{ID: n.ID, CreatedAt: n.CreatedAt}
		if n.ActivatedAt != nil {
			r.ActivatedAt = *n.ActivatedAt
		}
		if n.Mode != nil {
			r.Mode = strings.ToLower(*n.Mode)
		}
		if n.PolicyDefinition != nil {
			r.Definition = n.PolicyDefinition.Name
		}
		if n.PolicyRelease != nil {
			r.ReleaseID, r.ReleaseTag = n.PolicyRelease.ID, n.PolicyRelease.Tag
		}
		if n.Product != nil {
			r.ProductID, r.ProductName = n.Product.ID, n.Product.Name
		}
		if n.ProductRepository != nil {
			r.RepositoryURL = n.ProductRepository.URL
		}
		rows = append(rows, r)
	}
	return rows, out.PolicyBindings.TotalCount, nil
}

// TerminalSafe renders a platform-supplied string for a terminal: one with a
// non-printable rune (an escape sequence, a newline) is shown quoted.
func TerminalSafe(s string) string { return terminalSafeField(s) }
