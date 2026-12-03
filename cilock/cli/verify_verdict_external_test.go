// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"crypto"
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// externalWith builds an ExternalResult whose one envelope names subjects, as
// passed or as rejected.
func externalWith(name string, passed bool, subjects ...intoto.Subject) policy.ExternalResult {
	env := source.StatementEnvelope{Statement: intoto.Statement{Subject: subjects}, Reference: name + "-ref"}
	if passed {
		return policy.ExternalResult{Name: name, Passed: []policy.PassedExternal{{Envelope: env}}}
	}
	return policy.ExternalResult{Name: name, Rejected: []policy.RejectedExternal{{Envelope: env, Reason: errors.New("FAILED")}}}
}

// TestArtifactBinding_PassedExternalBindsItsSubject is #24940 item 1: a
// downstream policy with only externalAttestations (a VSA chain) passed on a
// VSA whose subject IS the artifact, and verify still refused the file as
// "not bound by any verified step" and printed "did NOT match" for --subjects.
// Only a policy of externals binds through them, and only a digest every
// evaluated external vouches for.
func TestArtifactBinding_PassedExternalBindsItsSubject(t *testing.T) {
	app := strings.Repeat("9a", 32)
	other := strings.Repeat("cd", 32)
	empty := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" // sha256(""), a hub value
	for _, tc := range []struct {
		name      string
		steps     map[string]policy.StepResult
		externals map[string]policy.ExternalResult
		supplied  string
		bound     bool
	}{
		{"passed VSA names the artifact", nil, map[string]policy.ExternalResult{"upstream": externalWith("upstream", true, intoto.Subject{Name: "app", Digest: map[string]string{"sha256": app}})}, "sha256:" + app, true},
		{"passed VSA names another artifact", nil, map[string]policy.ExternalResult{"upstream": externalWith("upstream", true, intoto.Subject{Name: "x", Digest: map[string]string{"sha256": other}})}, "sha256:" + app, false},
		{"rejected VSA never binds", nil, map[string]policy.ExternalResult{"upstream": externalWith("upstream", false, intoto.Subject{Name: "app", Digest: map[string]string{"sha256": app}})}, "sha256:" + app, false},
		{"same hex other algorithm", nil, map[string]policy.ExternalResult{"upstream": externalWith("upstream", true, intoto.Subject{Name: "app", Digest: map[string]string{"sha512": app}})}, "sha256:" + app, false},
		{"hub value never binds", nil, map[string]policy.ExternalResult{"upstream": externalWith("upstream", true, intoto.Subject{Name: "empty", Digest: map[string]string{"sha256": empty}})}, "sha256:" + empty, false},
		{"no externals", nil, nil, "sha256:" + app, false},
		// Review round 2: in a policy with steps, an external is a check on
		// the build (a scan of a library it consumed); its subject never
		// passed the build steps, so it binds nothing there.
		{"mixed policy: a scan of a consumed library binds nothing", map[string]policy.StepResult{"build": passedStep("build", intoto.Subject{Name: "app", Digest: map[string]string{"sha256": other}})},
			map[string]policy.ExternalResult{"scan": externalWith("scan", true, intoto.Subject{Name: "lib", Digest: map[string]string{"sha256": app}})}, "sha256:" + app, false},
		{"two externals both vouch", nil, map[string]policy.ExternalResult{
			"upstream": externalWith("upstream", true, intoto.Subject{Name: "app", Digest: map[string]string{"sha256": app}}),
			"vsa2":     externalWith("vsa2", true, intoto.Subject{Name: "app", Digest: map[string]string{"sha256": app}}),
		}, "sha256:" + app, true},
		{"only one of two externals vouches", nil, map[string]policy.ExternalResult{
			"upstream": externalWith("upstream", true, intoto.Subject{Name: "app", Digest: map[string]string{"sha256": app}}),
			"vsa2":     externalWith("vsa2", true, intoto.Subject{Name: "x", Digest: map[string]string{"sha256": other}}),
		}, "sha256:" + app, false},
		{"a skipped external is not asked", nil, map[string]policy.ExternalResult{
			"upstream": externalWith("upstream", true, intoto.Subject{Name: "app", Digest: map[string]string{"sha256": app}}),
			"vsa2":     {Name: "vsa2", Skipped: true},
		}, "sha256:" + app, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := tc.steps
			err := requireArtifactBinding(tc.supplied, steps, tc.externals, manifestIndex{}, nil)
			var stderr bytes.Buffer
			writeVerifyBindingLines(&stderr, []string{tc.supplied}, steps, tc.externals, nil)
			v := buildVerifyVerdict([]string{tc.supplied}, steps, tc.externals, nil)
			algorithm, hexDigest, _ := strings.Cut(tc.supplied, ":")
			require.Equal(t, "sha256", algorithm)
			vsaErr := requireVSASubjectBindings(map[string]cryptoutil.DigestSet{"app": {{Hash: crypto.SHA256}: hexDigest}}, steps, tc.externals, manifestIndex{}, nil)
			if tc.bound {
				require.NoError(t, err)
				require.NoError(t, vsaErr, "a passed external binds a VSA subject too")
				assert.Contains(t, stderr.String(), "verified: "+tc.supplied+` bound to external attestation "upstream" subject "app"`)
				assert.NotContains(t, stderr.String(), "did NOT match")
				assert.Equal(t, tc.supplied, v.MatchedSubject)
				assert.Equal(t, "upstream", v.External)
				assert.Empty(t, v.Step)
				return
			}
			require.Error(t, err)
			require.Error(t, vsaErr)
			assert.Contains(t, vsaErr.Error(), "refusing to sign a VSA")
			assert.Contains(t, err.Error(), "is not bound by any verified step or external attestation")
			assert.Contains(t, stderr.String(), "supplied artifact "+tc.supplied+" did NOT match")
			assert.Empty(t, v.MatchedSubject)
			assert.Empty(t, v.External)
		})
	}
}
