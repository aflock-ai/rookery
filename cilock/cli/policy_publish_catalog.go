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
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/aflock-ai/rookery/attestation/policy"
)

// publishCatalog is the --catalog sidecar a release publishes beside its
// policy (judge docs/design/planned/pushgate-refusal-codes.md, Decided 3): the
// exact bytes the person approves by sha256 and the platform stores.
type publishCatalog struct {
	raw    string
	sha256 string
	parsed *policy.PolicyCatalog
}

// readPublishCatalog reads and parses the catalog before anyone is asked to
// sign in, so a malformed catalog costs nobody an approval. A catalog that
// does not parse whole is refused; there is no partial catalog. given is
// whether --catalog was passed: an empty path passed (an unset variable) is
// refused rather than read as no catalog.
func readPublishCatalog(path string, given bool) (*publishCatalog, error) {
	if path == "" {
		if given {
			return nil, errors.New("--catalog was given an empty path; name the catalog file, or leave the flag out to publish without one")
		}
		return nil, nil
	}
	f, err := os.Open(path) //nolint:gosec // user-supplied catalog path
	if err != nil {
		return nil, fmt.Errorf("read policy catalog %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, policy.MaxPolicyCatalogBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read policy catalog %q: %w", path, err)
	}
	parsed, err := policy.ParsePolicyCatalog(raw)
	if err != nil {
		return nil, fmt.Errorf("policy catalog %q: %w", path, err)
	}
	sum := sha256.Sum256(raw)
	return &publishCatalog{raw: string(raw), sha256: hex.EncodeToString(sum[:]), parsed: parsed}, nil
}

// errCatalogWithAgent refuses a catalog on the enrolled-agent path: the
// agent's ceremony door carries no catalog, and dropping it silently would
// publish a release without the codes asked for.
var errCatalogWithAgent = errors.New("--catalog publishes only through a person's own approval, and an agent is enrolled here: run again with --as-human, or without --catalog")

// bind names the catalog's sha256 in the approval and returns the exact bytes
// the publish call sends; nil binds nothing and returns "".
func (c *publishCatalog) bind(approval *policyPublishApproval) string {
	if c == nil {
		return ""
	}
	approval.CatalogSHA256 = c.sha256
	return c.raw
}

// checkPublishCatalog is publish-time conformance (section 3.2) over the
// hydrated document the person will approve: every coded deny names a code
// the catalog declares, with params it lists. A miss refuses the publish
// before the approval is asked for. A declared code no deny emits is printed
// and does not refuse. Nil (no --catalog) checks nothing.
func checkPublishCatalog(out io.Writer, c *publishCatalog, payloadType, hydrated string) error {
	if c == nil {
		return nil
	}
	p, err := policy.DecodePolicyEnvelope(payloadType, []byte(hydrated))
	if err != nil {
		return fmt.Errorf("decode the hydrated policy to check it against the catalog: %w", err)
	}
	res := policy.CheckCatalogConformance(p, c.parsed)
	for _, code := range res.Unused {
		_, _ = fmt.Fprintf(out, "catalog: %s is declared but no deny emits it\n", code)
	}
	if len(res.Errors) > 0 {
		return fmt.Errorf("the policy does not conform to its catalog, so nothing was published:\n  %s", strings.Join(res.Errors, "\n  "))
	}
	return nil
}
