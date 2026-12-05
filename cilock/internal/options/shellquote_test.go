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
	"os/exec"
	"strings"
	"testing"
)

// hostileDefinitionName is a stored definition name no shell may split,
// expand or run when an operator pastes the recovery commands that carry it.
const hostileDefinitionName = "a b'; $(echo PWNED) `echo PWNED` ${HOME};\nnext"

// A real shell reads shellQuoteArg's output back as one word holding exactly
// the input (judge #25054). Same property as cli.shellQuote's test.
func TestShellQuoteArg_IsOneInertWord(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skipf("no POSIX shell available: %v", err)
	}
	for _, raw := range []string{hostileDefinitionName, "it's", "", "'", `"$x"`} {
		quoted := shellQuoteArg(raw)
		out, err := exec.Command(sh, "-c", `set -- `+quoted+`; printf '%s\n' "$#"; printf '%s' "$1"`).Output() //nolint:gosec // the test feeds the shell this exact string
		if err != nil {
			t.Fatalf("shell rejected %s: %v", quoted, err)
		}
		count, got, _ := strings.Cut(string(out), "\n")
		if count != "1" || got != raw {
			t.Errorf("%s expanded to %s word(s) %q, want one word %q", quoted, count, got, raw)
		}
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
	quoted := shellQuoteArg(hostileDefinitionName)
	onPlatform := " --platform-url " + shellQuoteArg(platform)
	for _, want := range []string{
		"publish -f <policy source> -d " + quoted + " -t <new tag>" + onPlatform + "`",
		"bind -d " + quoted + " -t <new tag> --product " + shellQuoteArg("prod 1") + onPlatform + "`",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should contain %q, got %q", want, err.Error())
		}
	}
}
