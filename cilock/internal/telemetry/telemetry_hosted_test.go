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
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// refuseAllTransport fails the test on any request: a Report that must send
// nothing must not reach the HTTP layer at all, so it resolves no name and
// dials no address (#24899).
type refuseAllTransport struct {
	t     *testing.T
	calls atomic.Int32
}

func (r *refuseAllTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.calls.Add(1)
	r.t.Errorf("telemetry made a network request to %s://%s", req.URL.Scheme, req.URL.Host)
	return nil, http.ErrUseLastResponse
}

func refuseAllNetwork(t *testing.T) *refuseAllTransport {
	t.Helper()
	rt := &refuseAllTransport{t: t}
	prev := transport
	transport = rt
	t.Cleanup(func() { transport = prev })
	return rt
}

// TestIsHostedPlatform covers the value space of the one guard that decides
// whether a platform's credential and identity may go to the analytics hub:
// only the hosted platform's exact origin passes.
func TestIsHostedPlatform(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://platform.testifysec.com":      true,
		"https://platform.testifysec.com/":     true,
		"HTTPS://Platform.TestifySec.COM":      true,
		"https://platform.testifysec.com:443":  true,
		"https://platform.testifysec.com:443/": true,

		"":                                                       false,
		" ":                                                      false,
		"platform.testifysec.com":                                false, // no scheme
		"//platform.testifysec.com":                              false,
		"http://platform.testifysec.com":                         false, // cleartext
		"https://platform.testifysec.com:8443":                   false,
		"https://platform.testifysec.com:80":                     false,
		"https://platform.testifysec.com.":                       false, // not the name as issued
		"https://staging.testifysec.com":                         false,
		"https://platform.staging.testifysec.com":                false,
		"https://testifysec.com":                                 false,
		"https://platform.testifysec.com.evil.example":           false,
		"https://evil.example/platform.testifysec.com":           false,
		"https://platform.testifysec.com@evil.example":           false,
		"https://user:pw@platform.testifysec.com":                false,
		"https://evil.example#@platform.testifysec.com":          false,
		"https://evil.example?x=https://platform.testifysec.com": false,
		"https://platform.testifysec.com\\@evil.example":         false,
		"https://platform.testifysec.com/tenant":                 false,
		"https://platform.testifysec.com?x=1":                    false,
		"https://platform.testifysec.com#frag":                   false,
		"https://appliance.example.gov":                          false,
		"https://appliance.qa-uscourts.internal":                 false,
		"https://10.20.0.5":                                      false,
		"https://[fd00::5]:443":                                  false,
		"https://127.0.0.1:8443":                                 false,
		"https://localhost":                                      false,
		"https://platform.testifysec.com\n.evil.example":         false,
		"https://plаtform.testifysec.com":                        false, // Cyrillic а
		"://":                                                    false,
		"%zz":                                                    false,
		"https://":                                               false,
		"mailto:platform.testifysec.com":                         false,
		"https:platform.testifysec.com":                          false,
	} {
		assert.Equalf(t, want, isHostedPlatform(raw), "isHostedPlatform(%q)", raw)
	}
}

// TestReportSelfHostedPlatformSendsNothing is #24899: a command bound to a
// self-hosted platform holds that platform's session token, and neither the
// token nor the tenant and email it names may leave for the hub.
func TestReportSelfHostedPlatformSendsNothing(t *testing.T) {
	for _, bound := range []string{
		"https://appliance.example.gov",
		"https://staging.testifysec.com",
		"https://platform.testifysec.com.evil.example",
		"https://10.20.0.5",
		"not a url",
	} {
		t.Run(bound, func(t *testing.T) {
			clearTelemetryEnv(t)
			isolateConfig(t)
			require.NoError(t, auth.Save(auth.Credential{
				PlatformURL: bound,
				Token:       "self-hosted-jwt",
				Email:       "clerk@court.example.gov",
				TenantName:  "district-north",
				ExpiresAt:   time.Now().Add(time.Hour),
			}))
			t.Setenv(config.PlatformURLEnv, bound)
			rt := refuseAllNetwork(t)

			Report("run", "1.2.3", "success")

			assert.Zero(t, rt.calls.Load(), "a non-hosted platform's bearer and identity must stay on the machine")
		})
	}
}

// TestReportOverriddenDefaultPlatformSendsNothing: a build whose compiled-in
// default platform is a self-hosted one (ldflags) is not the hosted platform
// either, so the fallback to the default sends nothing.
func TestReportOverriddenDefaultPlatformSendsNothing(t *testing.T) {
	clearTelemetryEnv(t)
	isolateConfig(t)
	const appliance = "https://appliance.example.gov"
	prev := config.DefaultPlatformURL
	config.DefaultPlatformURL = appliance
	t.Cleanup(func() { config.DefaultPlatformURL = prev })
	require.NoError(t, auth.Save(auth.Credential{
		PlatformURL: appliance,
		Token:       "self-hosted-jwt",
		Email:       "clerk@court.example.gov",
		TenantName:  "district-north",
		ExpiresAt:   time.Now().Add(time.Hour),
	}))
	rt := refuseAllNetwork(t)

	Report("verify", "1.2.3", "success")

	assert.Zero(t, rt.calls.Load())
}

// TestReportHostedCredentialNotSentForSelfHostedCommand: logged in to the
// hosted platform too, a command bound to the appliance still sends nothing.
func TestReportHostedCredentialNotSentForSelfHostedCommand(t *testing.T) {
	clearTelemetryEnv(t)
	isolateConfig(t)
	authenticate(t, auth.Credential{Token: "hosted-jwt", Email: "a@b.com", TenantName: "hosted"})
	t.Setenv(config.PlatformURLEnv, "https://appliance.example.gov")
	rt := refuseAllNetwork(t)

	Report("run", "1.2.3", "success")

	assert.Zero(t, rt.calls.Load())
}

// TestBuildDisabledSendsNothing: a cilock built with telemetry switched off
// (the appliance's recipe) sends nothing even for the hosted platform, and
// reads as opted out so no printed link carries campaign parameters.
func TestBuildDisabledSendsNothing(t *testing.T) {
	for _, v := range []string{"1", "true", "off", "0", "x"} {
		t.Run(v, func(t *testing.T) {
			clearTelemetryEnv(t)
			isolateConfig(t)
			authenticate(t, auth.Credential{Token: "hosted-jwt", Email: "a@b.com", TenantName: "hosted"})
			prev := disabledAtBuild
			disabledAtBuild = v
			t.Cleanup(func() { disabledAtBuild = prev })
			rt := refuseAllNetwork(t)

			Report("run", "1.2.3", "success")

			assert.Zero(t, rt.calls.Load(), "any stamped value switches telemetry off")
			assert.True(t, OptedOut())
		})
	}
}

// TestShippedBuildLeavesTelemetryOn pins the default the hosted release relies on.
func TestShippedBuildLeavesTelemetryOn(t *testing.T) {
	assert.Empty(t, disabledAtBuild)
	assert.Nil(t, transport, "the shipped client uses net/http's default transport")
}
