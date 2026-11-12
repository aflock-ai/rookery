// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/stretchr/testify/require"
)

const testClassMap = `{"entries":[{"pattern":"auth/**","classes":["critical"]},{"pattern":"deploy/**","classes":["critical","ops"]}]}`

func writeTemp(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

func TestClassScopeFromFlags(t *testing.T) {
	m := writeTemp(t, "map.json", testClassMap)
	cases := []struct {
		name    string
		changes string
		classes []string
		inc     bool
	}{
		{"touches auth", `{"complete":true,"changes":[{"path":"auth/login.go"},{"path":"README.md"}]}`, []string{"critical"}, false},
		{"rename out of deploy", `{"complete":true,"changes":[{"path":"misc/a.yaml","old_path":"deploy/a.yaml","status":"R"}]}`, []string{"critical", "ops"}, false},
		{"touches nothing", `{"complete":true,"changes":[{"path":"README.md"}]}`, []string{}, false},
		{"complete omitted is incomplete", `{"changes":[]}`, []string{"critical", "ops"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			scope, rep, err := classScopeFromFlags(context.Background(), options.VerifyOptions{ClassMapPath: m, UnverifiedChangedPathsPath: writeTemp(t, "c.json", c.changes)})
			require.NoError(t, err)
			require.Equal(t, c.classes, scope.Classes)
			require.Equal(t, c.inc, scope.Incomplete)
			require.Contains(t, scope.MapDigest, "sha256:")
			require.Equal(t, ChangeListUnverified, rep.Source)
		})
	}
}

func TestClassScopeFromFlagsRefusals(t *testing.T) {
	m := writeTemp(t, "map.json", testClassMap)
	c := writeTemp(t, "c.json", `{"complete":true,"changes":[]}`)

	scope, rep, err := classScopeFromFlags(context.Background(), options.VerifyOptions{})
	require.NoError(t, err)
	require.Nil(t, rep)
	require.Nil(t, scope, "no flags: no scope, so the engine refuses a class-scoped policy")

	for name, vo := range map[string]options.VerifyOptions{
		"map only":       {ClassMapPath: m},
		"changes only":   {UnverifiedChangedPathsPath: c},
		"both flags":     {ClassMapPath: m, ChangedPaths: true, UnverifiedChangedPathsPath: c},
		"derive no map":  {ChangedPaths: true},
		"base-ref alone": {BaseRef: "origin/main"},
		"missing map":    {ClassMapPath: filepath.Join(t.TempDir(), "nope"), UnverifiedChangedPathsPath: c},
		"bad map":        {ClassMapPath: writeTemp(t, "bad.json", `{"entries":[],"x":1}`), UnverifiedChangedPathsPath: c},
		"bad changes":    {ClassMapPath: m, UnverifiedChangedPathsPath: writeTemp(t, "bad2.json", `{"complete":true,"changes":[],"x":1}`)},
		"trailing data":  {ClassMapPath: m, UnverifiedChangedPathsPath: writeTemp(t, "bad3.json", `{"complete":true,"changes":[]} {}`)},
	} {
		_, _, err := classScopeFromFlags(context.Background(), vo)
		require.Error(t, err, name)
	}
}

func TestResolvePolicyPayloadTypeAppliesTo(t *testing.T) {
	doc := []byte(`{"steps":{"build":{},"review":{"appliesTo":{"class":"critical"}}}}`)
	got, err := resolvePolicyPayloadType(false, pv7LegacyV01, doc)
	require.NoError(t, err)
	require.Equal(t, "https://aflock.ai/policy/v0.3", got)
	got, err = resolvePolicyPayloadType(true, "https://aflock.ai/policy/v0.3", doc)
	require.NoError(t, err)
	require.Equal(t, "https://aflock.ai/policy/v0.3", got)
	for _, dt := range []string{pv7AflockV01, pv7LegacyV01, pv7AflockV02} {
		_, err = resolvePolicyPayloadType(true, dt, doc)
		require.ErrorContains(t, err, "applies-to-needs-policy-v0.3")
	}
}
