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

import "testing"

// The root's post-run hook reports usage telemetry for a successful command
// unless it was offline (#24880): run, sign and verify are offline with
// --offline or --platform-url "", and only then.
func TestOfflineCommandReportsNoTelemetry(t *testing.T) {
	var reported []string
	prev := reportTelemetry
	reportTelemetry = func(name, _, _ string) { reported = append(reported, name) }
	t.Cleanup(func() { reportTelemetry = prev })

	for _, name := range []string{"run", "sign", "verify"} {
		for args, offline := range map[string]bool{
			"":                                    false,
			"--offline":                           true,
			"--offline=false":                     false,
			"--platform-url=":                     true,
			"--platform-url=https://example.test": false,
		} {
			root := New()
			sub, _, err := root.Find([]string{name})
			if err != nil || sub.Name() != name {
				t.Fatalf("no %s command: %v", name, err)
			}
			if args != "" {
				if err := sub.ParseFlags([]string{args}); err != nil {
					t.Fatalf("%s %s: %v", name, args, err)
				}
			}
			reported = nil
			root.PersistentPostRun(sub, nil)
			want := 1
			if offline {
				want = 0
			}
			if len(reported) != want {
				t.Errorf("%s %q: telemetry reported %d times, want %d", name, args, len(reported), want)
			}
		}
	}
}
