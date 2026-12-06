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
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/updatecheck"
)

// skipVersionCheckEnv disables the daily new-version check entirely —
// documented in the root --help for air-gapped / locked-down environments.
const skipVersionCheckEnv = "CILOCK_SKIP_VERSION_CHECK"

// updateCheckDisabledAtBuild switches the release check off for a whole build
// when a release recipe stamps any value into it:
//
//	-X github.com/aflock-ai/rookery/cilock/cli.updateCheckDisabledAtBuild=1
//
// The appliance's cilock is built this way (deploy/distserver/seed-appliance.sh,
// CILOCK_LDFLAGS). Any non-empty value disables.
var updateCheckDisabledAtBuild = ""

// startUpdateCheck wires the environment into the updatecheck package and
// kicks off the background check. It returns nil (never notify) for opted-out
// runs, shell-completion invocations, and unstamped/pre-release builds.
// The base URL honors CILOCK_DIST_BASE, the same override install.sh uses.
//
// Env access is direct os.Getenv by design: the cilock module does not use
// Viper anywhere (see CILOCK_NO_EMBEDDED_TRUST in verify.go and the CILOCK_*
// reads in run.go for the established pattern) — the Viper-only registry rule
// applies to judge-api configuration, not to this standalone CLI module.
func startUpdateCheck(args []string) *updatecheck.Check {
	// A build whose release channel is not cilock.dev (the cilock an appliance
	// serves is upgraded with the appliance, #24907) never asks it.
	if updateCheckDisabledAtBuild != "" {
		return nil
	}
	// Execute starts this worker before command validation. Invalid compiled
	// defaults must not start network I/O; command gates report the error while
	// help and version remain usable.
	if _, _, err := config.EvidenceDefaults(); err != nil {
		return nil
	}
	if v := os.Getenv(skipVersionCheckEnv); v == "1" || strings.EqualFold(v, "true") {
		return nil
	}
	if skipUpdateCheckForArgs(args) {
		return nil
	}

	base := cilockDistBase()
	cacheDir := ""
	if d, err := os.UserCacheDir(); err == nil {
		cacheDir = filepath.Join(d, binaryName)
	}
	return updatecheck.Start(updatecheck.Config{
		Tool:          binaryName,
		Current:       Version,
		ManifestURL:   base + "/dl/manifest.json",
		CacheDir:      cacheDir,
		UpdateCommand: cilockInstallCommand(),
		SkipEnvVar:    skipVersionCheckEnv,
		IsTTY:         isCharDevice(os.Stderr),
		InCI:          os.Getenv("CI") != "",
	})
}

// skipUpdateCheckForArgs suppresses the check for shell-completion plumbing,
// where any stray stderr output pollutes the completion machinery, and for
// bare help rendering or an explicitly disabled platform (offline invocation).
//
// Cobra permits persistent flags BEFORE the subcommand (`cilock --log-level
// debug completion bash`), so this scans every bare (non-flag) token rather
// than just args[0]. Scanning stops at "--": later tokens are the wrapped
// command's argv (`cilock run -- make ...`), never cobra subcommands. The
// scan is deliberately conservative — a flag VALUE that happens to equal a
// sensitive word suppresses a nicety, never breaks a command.
func skipUpdateCheckForArgs(args []string) bool {
	sawCommandWord := false
	offline := false
	offlineAlias := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		// Match both pflag spellings and last-value-wins semantics without
		// changing the command's endpoint or explicit trust overrides.
		if a == "--platform-url" && i+1 < len(args) {
			i++
			offline = args[i] == ""
			continue
		}
		if value, ok := strings.CutPrefix(a, "--platform-url="); ok {
			offline = value == ""
			continue
		}
		if a == "--offline" {
			offlineAlias = true
			continue
		}
		if value, ok := strings.CutPrefix(a, "--offline="); ok {
			offlineAlias, _ = strconv.ParseBool(value)
			continue
		}
		// Help flags anywhere before "--" mean help rendering, not real work
		// (`cilock verify --help`) — checked before the generic flag skip.
		switch a {
		case "--help", "-h", "--" + helpAdvancedFlag:
			return true
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		switch a {
		case "completion", cobraCompleteCmd, cobraCompleteNoDescCmd, "help":
			return true
		case "skill", workCommandName, gitStampCommandName:
			// `cilock skill` only reads its embedded files and writes local
			// ones, and `cilock work` reads and writes one local file; they
			// promise no network I/O, so no release check either. `cilock git
			// stamp` runs from the prepare-commit-msg hook on every commit.
			return true
		case agentEventCommandName:
			// `cilock agent event` runs from a coding agent's hook on every
			// prompt; a release check there is a network call and a stderr
			// line per hook for nothing the operator reads.
			return true
		}
		sawCommandWord = true
	}
	// No bare token at all (bare `cilock`): help rendering only.
	return offline || offlineAlias || !sawCommandWord
}

// Cobra's hidden completion entry points (cobra.ShellCompRequestCmd /
// ShellCompNoDescRequestCmd), inlined to avoid importing cobra here.
const (
	cobraCompleteCmd       = "__complete"
	cobraCompleteNoDescCmd = "__completeNoDesc"
)

// isCharDevice reports whether f is a terminal, stdlib-only (no isatty dep).
func isCharDevice(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
