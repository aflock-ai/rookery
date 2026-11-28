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

import (
	"context"
	"fmt"
)

// policyReleaseLabelsQuery names the releases a repository's Pushgate row
// carries by id. The platform scopes policyReleases to the viewer's tenant
// server-side, so an id from another tenant simply has no row here.
const policyReleaseLabelsQuery = `query CilockReleaseLabels($ids: [ID!]!, $first: Int!) {
  policyReleases(first: $first, where: {idIn: $ids}) {
    edges { node { id tag policyDefinition { name } } }
  }
}`

// ReleaseLabel is how a person knows a release: the definition's name and the
// release's tag. Display only; the release id stays the identity.
type ReleaseLabel struct {
	Definition string
	Tag        string
}

// ReleaseLabels returns the label of each release id the platform can show the
// session, keyed by id. An id it cannot show is absent, not an error. The
// request is capped at readListCap ids, far above the eight releases one
// repository's assignment can hold.
func (c *PolicyClient) ReleaseLabels(ctx context.Context, ids []string) (map[string]ReleaseLabel, error) {
	labels := map[string]ReleaseLabel{}
	if len(ids) == 0 {
		return labels, nil
	}
	if len(ids) > readListCap {
		ids = ids[:readListCap]
	}
	var out struct {
		PolicyReleases struct {
			Edges []struct {
				Node struct {
					ID               string `json:"id"`
					Tag              string `json:"tag"`
					PolicyDefinition *struct {
						Name string `json:"name"`
					} `json:"policyDefinition"`
				} `json:"node"`
			} `json:"edges"`
		} `json:"policyReleases"`
	}
	vars := map[string]any{"ids": ids, gqlVarFirst: readListCap}
	if err := c.post(ctx, policyReleaseLabelsQuery, vars, &out); err != nil {
		return nil, fmt.Errorf("read release names: %w", err)
	}
	for _, e := range out.PolicyReleases.Edges {
		l := ReleaseLabel{Tag: e.Node.Tag}
		if e.Node.PolicyDefinition != nil {
			l.Definition = e.Node.PolicyDefinition.Name
		}
		labels[e.Node.ID] = l
	}
	return labels, nil
}
