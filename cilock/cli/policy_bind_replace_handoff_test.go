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
)

// The hand-off checks the repository before it opens a replacement review,
// exactly as the wait does: a typo in --replaces must not send a person to a
// review that only adds the new release to the wrong repository.
func TestBindPushgateReplaceHandoffWithNeitherReleaseOnTheRepositoryOpensNothing(t *testing.T) {
	gate := &scriptedGate{rows: []string{gateRow(3, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee=warn")}}
	srv, _ := gateServer(t, gate.serve)
	stubPushgateDiscovery(t, srv.URL, nil)
	opened := stubReviewOpener(t)
	stubSession(t, bindPlatform)
	prev := gateReadClient
	t.Cleanup(func() { gateReadClient = prev })
	gateReadClient = srv.Client()
	out, err := runCmd(t, PolicyBindPushgateCmd(), "--release", bindNewRelease, "--replaces", bindOldRelease, "--repo", bindRepo, "--wait=false", "--platform-url", bindPlatform)
	if code := exitCodeFor(err); code != 64 || err == nil || !strings.Contains(err.Error(), "nothing to replace") {
		t.Fatalf("exit %d, %v; want 64\n%s", code, err, out)
	}
	if len(*opened) != 0 {
		t.Fatalf("the hand-off opened %v for a change with nothing to replace", *opened)
	}
}

func TestBindPushgateReplaceHandoffOpensTheReviewOnceTheRepositoryHoldsTheOldRelease(t *testing.T) {
	gate := &scriptedGate{rows: []string{gateRow(7, bindOldRelease+"=warn")}}
	srv, _ := gateServer(t, gate.serve)
	stubPushgateDiscovery(t, srv.URL, nil)
	opened := stubReviewOpener(t)
	stubSession(t, bindPlatform)
	prev := gateReadClient
	t.Cleanup(func() { gateReadClient = prev })
	gateReadClient = srv.Client()
	out, err := runCmd(t, PolicyBindPushgateCmd(), "--release", bindNewRelease, "--replaces", bindOldRelease, "--repo", bindRepo, "--wait=false", "--platform-url", bindPlatform)
	if err != nil {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if len(*opened) != 1 || !strings.Contains((*opened)[0], "replaces="+bindOldRelease) {
		t.Fatalf("opened %v, want one review that names the release it replaces", *opened)
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if len(gate.seen) != 1 {
		t.Fatalf("the hand-off read the gate %d times, want once: %v", len(gate.seen), gate.seen)
	}
}

// Without a login the repository cannot be read, so a replacement is never
// handed off, whether the wait was typed or only the default.
func TestBindPushgateReplaceWithoutALoginOpensNothingAndExits2(t *testing.T) {
	stubPushgateDiscovery(t, "https://pushgate.dev", nil)
	for _, args := range [][]string{{"--wait=false"}, {}, {"--wait"}} {
		opened := stubReviewOpener(t)
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		all := append([]string{"--release", bindNewRelease, "--replaces", bindOldRelease, "--repo", bindRepo, "--platform-url", bindPlatform}, args...)
		out, err := runCmd(t, PolicyBindPushgateCmd(), all...)
		if code := exitCodeFor(err); code != 2 {
			t.Errorf("%v: exit %d (%v), want 2\n%s", args, code, err, out)
		}
		if len(*opened) != 0 {
			t.Errorf("%v: opened %v with no login to check the repository", args, *opened)
		}
	}
}

// A release list the gate cannot read says nothing about what is assigned, so
// the hand-off is exit 2 with nothing opened, never "nothing to replace".
func TestBindPushgateReplaceHandoffWithAnUnreadableReleaseListOpensNothingAndExits2(t *testing.T) {
	gate := &scriptedGate{rows: []string{`{"connection_id":"` + bindRepo + `","generation":4,"releases":[],"releases_unreadable":true,"presets":["signed"],"preset_modes":{"signed":"block"}}`}}
	srv, _ := gateServer(t, gate.serve)
	stubPushgateDiscovery(t, srv.URL, nil)
	opened := stubReviewOpener(t)
	stubSession(t, bindPlatform)
	prev := gateReadClient
	t.Cleanup(func() { gateReadClient = prev })
	gateReadClient = srv.Client()
	out, err := runCmd(t, PolicyBindPushgateCmd(), "--release", bindNewRelease, "--replaces", bindOldRelease, "--repo", bindRepo, "--wait=false", "--platform-url", bindPlatform)
	if code := exitCodeFor(err); code != 2 || err == nil || strings.Contains(err.Error(), "nothing to replace") {
		t.Fatalf("exit %d, %v; want 2 and no claim that there is nothing to replace\n%s", code, err, out)
	}
	if len(*opened) != 0 {
		t.Fatalf("the hand-off opened %v on a list it could not read", *opened)
	}
}

// An empty variable must not turn a swap into a plain bind.
func TestBindPushgateRefusesAnExplicitlyEmptyReplaces(t *testing.T) {
	stubPushgateDiscovery(t, "https://pushgate.dev", nil)
	opened := stubReviewOpener(t)
	_, err := runCmd(t, PolicyBindPushgateCmd(), "--release", bindNewRelease, "--replaces", "", "--repo", bindRepo, "--wait=false", "--platform-url", bindPlatform)
	if exitCodeFor(err) != 64 || err == nil || !strings.Contains(err.Error(), "--replaces is empty") {
		t.Fatalf("exit %d, %v", exitCodeFor(err), err)
	}
	if len(*opened) != 0 {
		t.Fatalf("opened %v", *opened)
	}
}
