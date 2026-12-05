// jade:ring local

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

package telemetry

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countingTransport answers every request with 204 and counts them, so a test
// sees whether Report sent an event without any network.
type countingTransport struct{ calls atomic.Int32 }

func (c *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
}

// TestDecideMatchesReport holds Decide, the answer `cilock doctor` prints,
// equal to what Report actually does for each case #25070 names: the hosted
// platform, a self-hosted platform, the appliance build, and each opt-out
// variable. A person's live session is stored for the platform in every case,
// so the decision is the only thing that can stop the send.
func TestDecideMatchesReport(t *testing.T) {
	const hosted = "https://platform.testifysec.com"
	const selfHosted = "https://appliance.example.gov"
	for _, tc := range []struct {
		name      string
		platform  string
		build     string
		env       map[string]string
		wantOn    bool
		wantInfix string
	}{
		{name: "hosted", platform: hosted, wantOn: true, wantInfix: "analytics.testifysec.com"},
		{name: "self-hosted", platform: selfHosted, wantInfix: "(appliance.example.gov) is not https://platform.testifysec.com"},
		{name: "self-hosted URL with userinfo and a query", platform: "https://u:s3cret@appliance.example.gov/x?token=s3cret", wantInfix: "(appliance.example.gov) is not"},
		{name: "appliance build", platform: hosted, build: "1", wantInfix: "this cilock build never sends"},
		{name: "appliance build, self-hosted", platform: selfHosted, build: "1", wantInfix: "this cilock build never sends"},
		{name: "CILOCK_NO_TELEMETRY", platform: hosted, env: map[string]string{"CILOCK_NO_TELEMETRY": "1"}, wantInfix: "turned off by CILOCK_NO_TELEMETRY"},
		{name: "DO_NOT_TRACK", platform: hosted, env: map[string]string{"DO_NOT_TRACK": "true"}, wantInfix: "turned off by DO_NOT_TRACK"},
		{name: "opt-out not set", platform: hosted, env: map[string]string{"DO_NOT_TRACK": "0"}, wantOn: true, wantInfix: "analytics.testifysec.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearTelemetryEnv(t)
			isolateConfig(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			prevBuild := disabledAtBuild
			disabledAtBuild = tc.build
			t.Cleanup(func() { disabledAtBuild = prevBuild })
			require.NoError(t, auth.Save(auth.Credential{
				PlatformURL: tc.platform,
				Token:       "session-jwt",
				Email:       "a@b.example",
				TenantName:  "t",
				ExpiresAt:   time.Now().Add(time.Hour),
			}))
			t.Setenv(config.PlatformURLEnv, tc.platform)
			rt := &countingTransport{}
			prevTransport := transport
			transport = rt
			t.Cleanup(func() { transport = prevTransport })

			d := Decide(tc.platform)
			Report("run", "1.2.3", "success")

			sent := rt.calls.Load() > 0
			assert.Equal(t, sent, d.On, "Decide must say what Report did")
			assert.Equal(t, tc.wantOn, d.On)
			assert.Contains(t, d.Detail, tc.wantInfix)
			assert.NotContains(t, d.Detail, "s3cret", "the line prints the platform's host only")
			if d.On {
				assert.True(t, strings.HasPrefix(d.Detail, "on: "), d.Detail)
				assert.Contains(t, d.Hint, "CILOCK_NO_TELEMETRY=1")
				assert.Contains(t, d.Hint, "DO_NOT_TRACK=1")
			} else {
				assert.True(t, strings.HasPrefix(d.Detail, "off: "), d.Detail)
				assert.Empty(t, d.Hint)
			}
		})
	}
}
