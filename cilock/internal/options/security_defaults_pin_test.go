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

package options

import (
	"testing"

	"github.com/spf13/cobra"
)

// Two lines of run.go that a mutation run found no test pinning (conformance baseline for the cilock-ci trusted
// replay): a flag default that decides whether a plain-HTTP timestamp authority is accepted, and the same-origin
// guard that decides whether a token may be sent to a URL. Both are security decisions; each had been flippable
// with the package's own suite still green.

// A fresh command must refuse a plain-HTTP timestamp authority unless the operator asks for it.
func TestTimestampAllowHTTPDefaultsToRefusing(t *testing.T) {
	ro := &RunOptions{}
	cmd := &cobra.Command{Use: "run"}
	ro.AddFlags(cmd)
	f := cmd.Flags().Lookup("timestamp-allow-http")
	if f == nil {
		t.Fatal("--timestamp-allow-http is not registered")
	}
	if f.DefValue != "false" || ro.TimestampAllowHTTP {
		t.Fatalf("--timestamp-allow-http defaults to %q (field %v), want false: a plain-HTTP timestamp authority must be opt-in", f.DefValue, ro.TimestampAllowHTTP)
	}
}

// sameOrigin is true only for two parseable absolute URLs with the same scheme and host. An empty string, a URL with
// no host or one that does not parse is never the same origin as anything, itself included, whichever side it is on.
func TestSameOriginRefusesWhatItCannotRead(t *testing.T) {
	const ok = "https://platform.example"
	for _, c := range []struct {
		name, a, b string
		want       bool
	}{
		{"same", ok, ok + "/path", true},
		{"other host", ok, "https://other.example", false},
		{"other scheme", ok, "http://platform.example", false},
		{"empty a", "", ok, false},
		{"empty b", ok, "", false},
		{"both empty", "", "", false},
		{"hostless a", "/just/a/path", ok, false},
		{"hostless b", ok, "/just/a/path", false},
		{"unparseable a", "http://[::1", ok, false},
		{"unparseable b", ok, "http://[::1", false},
	} {
		if got := sameOrigin(c.a, c.b); got != c.want {
			t.Errorf("%s: sameOrigin(%q, %q) = %v, want %v", c.name, c.a, c.b, got, c.want)
		}
	}
}
