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

// Package rootgate is how a test says it needs root. Such a test calls
// Require instead of writing its own euid check and t.Skip, so every root-gated
// test skips, runs and fails the same way and jade finds them by one marker.
//
// A skip passes its package, so a property only root can check was enforced
// nowhere that the tests ran as a user. jade root-gated-tests (jade/cmd) runs
// the packages as root with RequireEnv set and refuses a run in which a test
// printed SkipMarker, or in which an expected test never printed RanMarker.
package rootgate

import (
	"os"
	"testing"
)

const (
	// RequireEnv set to "1" turns the skip into a failure.
	RequireEnv = "ROOTGATE_REQUIRE"
	// SkipMarker starts the reason of a skipped test. jade reads it from
	// go test -json (jade/internal/rootgated); keep the two equal.
	SkipMarker = "rootgate: skipped, needs root: "
	// RanMarker is logged by a test that found itself root.
	RanMarker = "rootgate: ran as root: "
)

// Require returns when the test runs as root. Otherwise it skips, or fails
// when RequireEnv is "1". why says what the test needs root for.
func Require(t testing.TB, why string) {
	t.Helper()
	require(t, os.Geteuid(), os.Getenv(RequireEnv) == "1", why)
}

// require is Require with the uid and the policy as arguments.
func require(t testing.TB, euid int, must bool, why string) {
	t.Helper()
	switch {
	case euid == 0:
		t.Log(RanMarker + why)
	case must:
		t.Fatalf("%s=1 and this test needs root (euid %d): %s", RequireEnv, euid, why)
	default:
		t.Skip(SkipMarker + why)
	}
}
