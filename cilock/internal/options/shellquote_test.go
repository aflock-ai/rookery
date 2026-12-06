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
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// hostileDefinitionName is a stored definition name no shell may split,
// expand or run when an operator pastes the recovery commands that carry it.
const hostileDefinitionName = "a b'; $(echo PWNED) `echo PWNED` ${HOME};\nnext"

// A real shell reads ShellQuote's output back as one word holding exactly
// the input (judge #25054), and /bin/sh one inert word. Same property as
// cli.shellQuote's test. The newline makes ShellQuote write $'...' (#25106).
func TestShellQuoteArg_IsOneInertWord(t *testing.T) {
	for _, raw := range []string{hostileDefinitionName, "it's", "", "'", `"$x"`} {
		requireOneWordInEveryShell(t, ShellQuote(raw), raw)
	}
}

// The missing-envelope recovery commands carry the stored name as that word.
func TestResolveBoundPolicy_MissingEnvelopeHintIsOneInertWord(t *testing.T) {
	name, err := json.Marshal(hostileDefinitionName)
	if err != nil {
		t.Fatal(err)
	}
	srv := bindingsServer(t, `{"data":{"policyBindings":{"edges":[{"node":{
		"id":"bind-1","createdAt":"2026-07-09T15:04:05Z",
		"policyDefinition":{"id":"def-1","name":`+string(name)+`},
		"policyRelease":{"id":"rel-1","tag":"v1.0.0","dsse":null}
	}}]}}}`, `{}`)
	defer srv.Close()

	const platform = "https://platform.example/it's"
	c := &PolicyClient{GraphQLURL: srv.URL, Token: "tok", PlatformURL: platform}
	_, err = c.ResolveBoundPolicy(context.Background(), "prod 1")
	if err == nil {
		t.Fatal("want an error for a release with no stored envelope")
	}
	// Both commands name the platform verify asked, and bind names the
	// product, so neither lands on the default platform or another product.
	quoted := ShellQuote(hostileDefinitionName)
	onPlatform := " --platform-url " + ShellQuote(platform)
	for _, want := range []string{
		"publish -f <policy source> -d " + quoted + " -t <new tag>" + onPlatform + "`",
		"bind -d " + quoted + " -t <new tag> --product " + ShellQuote("prod 1") + onPlatform + "`",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should contain %q, got %q", want, err.Error())
		}
	}
}
