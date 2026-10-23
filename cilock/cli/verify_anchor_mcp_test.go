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
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/spf13/cobra"
)

// TestVerifyAnchorPinOverMCPNeverFallsBackUnanchored: cilockd's MCP tool is
// the one other way a platform-anchor pin reaches verify (cilock has no
// config file or environment layer for it). A pin argument the caller GAVE is
// a pin whatever its value, so an empty or whitespace-only one renders to a
// given-but-empty flag that verify refuses, and a null is refused before
// anything runs. None of them may become an unanchored verify.
func TestVerifyAnchorPinOverMCPNeverFallsBackUnanchored(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)

	reg, err := mcptools.Build(daemonToolTree(), classes(t))
	if err != nil {
		t.Fatal(err)
	}
	tool, ok := reg.Tool("verify")
	if !ok || tool == nil {
		t.Fatal("cilockd exposes no verify tool")
	}

	resolve := func(t *testing.T, argv []string) error {
		t.Helper()
		vo := &options.VerifyOptions{}
		cmd := &cobra.Command{Use: "verify"}
		vo.AddFlags(cmd)
		if err := cmd.ParseFlags(append([]string{"--offline=false", "--platform-url", "https://platform.invalid"}, argv...)); err != nil {
			return err
		}
		return vo.ResolvePlatformDefaults(cmd)
	}

	for _, args := range []string{
		`{"platform-anchor-sha256":""}`,
		`{"platform-anchor-sha256":"   "}`,
		`{"platform-anchor":""}`,
		`{"platform-anchor":"   "}`,
	} {
		t.Run(args, func(t *testing.T) {
			argv, err := mcptools.Argv(tool, json.RawMessage(args))
			if err != nil {
				return // refused before anything runs: never unanchored
			}
			if err := resolve(t, argv); err == nil {
				t.Fatalf("SECURITY: MCP arguments %s (argv %q) verified unanchored", args, argv)
			}
		})
	}

	for _, args := range []string{`{"platform-anchor-sha256":null}`, `{"platform-anchor":null}`} {
		t.Run(args, func(t *testing.T) {
			if argv, err := mcptools.Argv(tool, json.RawMessage(args)); err == nil {
				t.Fatalf("SECURITY: a null pin was accepted as argv %q", argv)
			}
		})
	}
}
