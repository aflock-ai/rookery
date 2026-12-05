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

package cli

import (
	"strings"
	"testing"

	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/telemetry"
)

// TestDoctorTelemetryLineIsReportsDecision holds the doctor's telemetry line
// to telemetry.Decide, which telemetry.Report uses to decide whether to send
// (TestDecideMatchesReport holds Decide to Report, the appliance build
// included). A doctor that computed its own answer could drift from the
// binary's behaviour (#25070).
//
// The doctor binds --platform-url as the platform its own process reports for
// (bindDoctorPlatform), and the line reads telemetry.BoundPlatformURL, the
// URL Report resolves. So a doctor that prints "off" for a self-hosted
// platform does not then report its own run to the hosted one, even with a
// hosted session stored and CILOCK_PLATFORM_URL unset beforehand.
func TestDoctorTelemetryLineIsReportsDecision(t *testing.T) {
	const hosted = "https://platform.testifysec.com"
	const selfHosted = "https://appliance.example.gov"
	for _, tc := range []struct {
		name    string
		flag    string // --platform-url
		bound   string // CILOCK_PLATFORM_URL before the doctor runs
		env     map[string]string
		wantURL string
		wantOn  bool
	}{
		{name: "hosted", flag: hosted, wantURL: hosted, wantOn: true},
		{name: "self-hosted", flag: selfHosted, wantURL: selfHosted},
		{name: "self-hosted flag over a hosted binding", flag: selfHosted, bound: hosted, wantURL: selfHosted},
		{name: "no flag keeps the binding", bound: selfHosted, wantURL: selfHosted},
		{name: "CILOCK_NO_TELEMETRY", flag: hosted, wantURL: hosted, env: map[string]string{"CILOCK_NO_TELEMETRY": "1"}},
		{name: "DO_NOT_TRACK", flag: hosted, wantURL: hosted, env: map[string]string{"DO_NOT_TRACK": "1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CILOCK_NO_TELEMETRY", "")
			t.Setenv("DO_NOT_TRACK", "")
			// A build with telemetry switched off (the appliance's) reads as
			// opted out with no variable set; TestDecideMatchesReport covers it.
			buildOff := telemetry.OptedOut()
			t.Setenv(platformconfig.PlatformURLEnv, tc.bound)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			bindDoctorPlatform(tc.flag)
			if got := telemetry.BoundPlatformURL(); got != tc.wantURL {
				t.Fatalf("Report would report for %q, want %q", got, tc.wantURL)
			}
			r := &DoctorReport{OK: true}
			checkTelemetry(r, telemetry.BoundPlatformURL())

			c := findCheck(r, checkNameTelemetry)
			if c == nil {
				t.Fatal("doctor printed no telemetry line")
			}
			want := telemetry.Decide(telemetry.BoundPlatformURL())
			if c.Detail != want.Detail || c.Hint != want.Hint {
				t.Fatalf("doctor line %q / %q, Report decides %q / %q", c.Detail, c.Hint, want.Detail, want.Hint)
			}
			wantOn := tc.wantOn && !buildOff
			if got := strings.HasPrefix(c.Detail, "on: "); got != wantOn || want.On != wantOn {
				t.Fatalf("telemetry on=%v (decision %v), want %v: %q", got, want.On, wantOn, c.Detail)
			}
			if c.Status != doctorPass || !r.OK {
				t.Fatalf("the telemetry line is information, never a failure: %#v", c)
			}
		})
	}
}
