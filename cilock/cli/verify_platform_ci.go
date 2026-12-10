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
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/platformauth"
)

// A GitLab CI job verifies its own commit with its own ID tokens
// (docs/design/planned/gitlab-ci-tenant-binding.md section 7.5). The platform
// confines that verify to the token's commit under bindings that cover the
// job's project; this side only picks the tokens.

// ciJobTokenFn and ciResolveBindingFn are the job token selection and the
// binding exchange; package vars so tests stub them.
var (
	ciJobTokenFn       = auth.GitLabJobToken
	ciResolveBindingFn = platformauth.ResolveBinding
)

// resolveVerifySession is the platform verify's session. In a GitLab CI job
// it is always the job's own (gitLabJobVerifySession), never a saved login: a
// runner can hold another person's or another project's session, and the
// verdict must be for this job's project and commit. Anywhere else it is the
// token-bearing `cilock login` session, as before.
func resolveVerifySession(platformURLFlag string) (*policySession, error) {
	if _, inJob := auth.GitLabJob(); !inJob {
		return resolvePolicySession(platformURLFlag)
	}
	session, err := gitLabJobVerifySession(resolvePolicyPlatformURL(platformURLFlag))
	if err != nil {
		return nil, fmt.Errorf("platform verify in a GitLab CI job: %w", err)
	}
	return session, nil
}

// gitLabJobVerifySession builds the session from the job's declared ID
// tokens: the product from the binding exchange made with the login-audience
// token, and as the bearer the Archivista-audience token, the audience the
// project's trust credential names. The tokens are credentials: never logged.
func gitLabJobVerifySession(platformURL string) (*policySession, error) {
	pc := config.Derive(auth.NormalizeURL(platformURL))
	login, err := ciJobTokenFn(pc.OIDCLoginAudience)
	if err != nil {
		return nil, err
	}
	binding, err := ciResolveBindingFn(pc.PlatformURL, login.Raw, "")
	if err != nil {
		return nil, fmt.Errorf("resolve this project's product: %w", err)
	}
	if binding.ProductID == "" {
		return nil, errors.New("the platform bound this project to no product: link the project to a product, then re-run")
	}
	upload, err := ciJobTokenFn(pc.OIDCAudience)
	if err != nil {
		return nil, err
	}
	return &policySession{platformURL: pc.PlatformURL, ciJob: true, cred: &auth.Credential{
		PlatformURL: pc.PlatformURL,
		Token:       upload.Raw,
		TenantID:    binding.TenantID,
		ProductID:   binding.ProductID,
		ProductName: binding.ProductName,
	}}, nil
}

// ciVerifyScopeHint names the remedy when a GitLab job's verify, made with
// the job's own token, was refused for the missing attestation:verify scope
// (a project trusted before CI verify): add the scope to the project's trust
// in the platform card. It returns "" for any other session or outcome.
func ciVerifyScopeHint(gate *platformGate, session *policySession) string {
	if gate == nil || session == nil || !session.ciJob || session.cred == nil {
		return ""
	}
	for _, o := range gate.Outcomes {
		if o.Err == nil || !strings.Contains(o.Err.Error(), `"attestation:verify"`) {
			continue
		}
		hint := "this project's trust carries no attestation:verify, so its CI jobs cannot verify their own commit. " +
			"An owner or admin adds it to the project's trust in the platform"
		if link := gitLabCardLink(session.platformURL, session.cred.TenantID, "gitlab", os.Getenv("CI_PROJECT_ID"), os.Getenv("CI_SERVER_URL")); link != "" {
			hint += ": " + link
		}
		return hint
	}
	return ""
}

// gitLabTrustConflictHint adds the remedy to the platform's CONFLICT for a
// GitLab trust whose existing credential differs only in its scopes, most
// often a project trusted before CI jobs could verify their own commit. This
// session cannot change a credential (the platform never widens trust on a
// create), so it names the scopes it asked for and links to the card, where
// an owner or admin compares and changes them. Any other error is returned as
// it came.
func gitLabTrustConflictHint(err error, o *options.TrustOptions, r *options.ResolvedTrust) error {
	var conflict *options.TrustConflictError
	if o.Provider != "gitlab" || !errors.As(err, &conflict) || !slices.Equal(conflict.Fields, []string{"scopes"}) {
		return err
	}
	link := gitLabCardLink(o.PlatformURL, r.TenantID, o.Provider, o.Slug, r.IssuerURL)
	if link == "" {
		return err
	}
	return fmt.Errorf("%w\nthis project is already trusted with other scopes than the ones asked for (%s). A trust from before CI "+
		"jobs could verify their own commit lacks attestation:verify; an owner or admin compares and changes the scopes in the platform: %s",
		err, strings.Join(r.Scopes, ", "), link)
}
