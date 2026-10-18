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

// jade:ring local

package mcptools

import (
	"context"
	"encoding/json"
	"testing"
)

// Every spelling that names the installed origin canonicalises to it, and
// every value that is not an https origin is an error, never a guess.
func TestCanonicalPlatformURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://platform.example.com":      "https://platform.example.com",
		"https://Platform.Example.COM/":     "https://platform.example.com",
		"https://platform.example.com:443":  "https://platform.example.com",
		"HTTPS://platform.example.com":      "https://platform.example.com",
		"https://platform.example.com:8443": "https://platform.example.com:8443",
		"https://[::1]:8443":                "https://[::1]:8443",
	} {
		got, err := CanonicalPlatformURL(in)
		if err != nil || got != want {
			t.Errorf("CanonicalPlatformURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"", "platform.example.com", "http://platform.example.com", "ftp://platform.example.com",
		"https://", "https://user:pw@platform.example.com", "https://platform.example.com/api",
		"https://platform.example.com/?x=1", "https://platform.example.com/#f", "https://platform.example.com?",
		" https://platform.example.com", "https://platform.example.com ", "//platform.example.com",
		"https:platform.example.com", "https://platform.example.com:0", "https://platform.example.com:99999",
		"https://platform.example.com:", "https://[fe80::1%25eth0]", "https://ban\u212ak.example.com",
		"https://b\u00fccher.example.com", "https://@platform.example.com", "https://platform.example.com#",
	} {
		if got, err := CanonicalPlatformURL(bad); err == nil {
			t.Errorf("CanonicalPlatformURL(%q) = %q; want an error", bad, got)
		}
	}
}

func pinnedDispatcher(t *testing.T, fx *fixture, installed string) *Dispatcher {
	t.Helper()
	reg, err := Build(fx.tree(), fixtureTable)
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDispatcher(reg, fx.tree, testEnv).WithInstalledPlatform(installed)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A platform URL other than the installed one is refused before the command
// runs, so nothing the command would fetch is ever fetched. The installed
// one, in any spelling, is accepted and handed to the command canonical.
func TestCallerPlatformURLIsPinnedToTheInstalledOne(t *testing.T) {
	ctx := WithCaller(context.Background(), caller("1001"))
	for _, other := range []string{
		`"https://evil.example.com"`, `"https://platform.example.com.evil.example.com"`,
		`"https://platform.example.com:8443"`, `"http://platform.example.com"`,
		`"https://platform.example.com/api"`, `"not a url"`, `""`,
	} {
		fx := newFixture()
		out := pinnedDispatcher(t, fx, "https://platform.example.com").Call(ctx, "policy_validate",
			json.RawMessage(`{"policy":"p","platform-url":`+other+`}`))
		if out.Refusal == nil || out.Refusal.Code != CodePlatformURL {
			t.Errorf("platform-url %s: %+v; want %s", other, out, CodePlatformURL)
		}
		if fx.runs["validate"] != 0 {
			t.Errorf("platform-url %s: the command ran", other)
		}
	}
	for _, same := range []string{`"https://Platform.Example.com/"`, `"https://platform.example.com:443"`} {
		fx := newFixture()
		out := pinnedDispatcher(t, fx, "https://platform.example.com").Call(ctx, "policy_validate",
			json.RawMessage(`{"policy":"p","platform-url":`+same+`}`))
		if out.Refusal != nil || fx.seen["validate.platform"] != "https://platform.example.com" {
			t.Errorf("platform-url %s: %+v, command saw %q", same, out.Refusal, fx.seen["validate.platform"])
		}
	}
}

// With no platform-url argument the command still gets the installed one,
// never its own compiled-in default.
func TestInstalledPlatformURLIsInjected(t *testing.T) {
	fx := newFixture()
	out := pinnedDispatcher(t, fx, "https://self-hosted.example.com").Call(
		WithCaller(context.Background(), caller("1001")), "policy_validate", json.RawMessage(`{"policy":"p"}`))
	if out.Refusal != nil || fx.seen["validate.platform"] != "https://self-hosted.example.com" {
		t.Fatalf("%+v; command saw platform %q", out.Refusal, fx.seen["validate.platform"])
	}
}

// Archivista is pinned to the installed platform's own: injected when the
// call names none, which covers a command that clears its platform URL
// before deriving Archivista, and refused when the call names another.
func TestArchivistaIsPinnedToTheInstalledPlatform(t *testing.T) {
	ctx := WithCaller(context.Background(), caller("1001"))
	fx := newFixture()
	out := pinnedDispatcher(t, fx, "https://platform.example.com").Call(ctx, "policy_validate", json.RawMessage(`{"policy":"p"}`))
	if out.Refusal != nil || fx.seen["validate.archivista"] != "https://platform.example.com/archivista" {
		t.Fatalf("%+v; command saw archivista %q", out.Refusal, fx.seen["validate.archivista"])
	}
	for _, other := range []string{`"https://evil.example.com/archivista"`, `"https://platform.example.com/other"`} {
		fx := newFixture()
		out := pinnedDispatcher(t, fx, "https://platform.example.com").Call(ctx, "policy_validate",
			json.RawMessage(`{"policy":"p","archivista-server":`+other+`}`))
		if out.Refusal == nil || out.Refusal.Code != CodePlatformURL || fx.runs["validate"] != 0 {
			t.Errorf("archivista-server %s: %+v ran=%d; want %s", other, out.Refusal, fx.runs["validate"], CodePlatformURL)
		}
	}
}

// An installed URL that is not an https origin is a construction error, so a
// misconfigured daemon never serves with a pin it cannot compare against.
func TestInvalidInstalledPlatformIsAnError(t *testing.T) {
	reg, err := Build(newFixture().tree(), fixtureTable)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "http://platform.example.com", "https://platform.example.com/x"} {
		if _, err := NewDispatcher(reg, newFixture().tree, testEnv).WithInstalledPlatform(bad); err == nil {
			t.Errorf("WithInstalledPlatform(%q) accepted", bad)
		}
	}
}
