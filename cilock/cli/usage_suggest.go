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
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// The usage-error path (design CLI-11, AG-3): an unknown flag or subcommand
// names the nearest real spelling and exits 64.

// pflagUnknownFlag is how pflag v1.0.10 words an unknown long flag
// (errors.go NotExistError); TestUnknownFlagSuggests fails if it is reworded.
const pflagUnknownFlag = "unknown flag: --"

// cilockDistBase is where releases and install.sh come from: cilock.dev, or
// the mirror CILOCK_DIST_BASE names. The update check reads the same base.
func cilockDistBase() string {
	if base := strings.TrimRight(os.Getenv("CILOCK_DIST_BASE"), "/"); base != "" {
		return base
	}
	return "https://cilock.dev"
}

// cilockInstallCommand is the installer the dist base serves for the latest
// release. A mirror is named by its variable, never by its value: a private
// mirror's URL can carry credentials, and this line lands in CI logs.
func cilockInstallCommand() string {
	if strings.TrimSpace(os.Getenv("CILOCK_DIST_BASE")) != "" {
		return `curl -fsSL "${CILOCK_DIST_BASE%/}/install.sh" | sh`
	}
	return "curl -fsSL https://cilock.dev/install.sh | sh"
}

// applianceInstallHint names where cilock comes from on a host that cannot
// reach cilock.dev (#24940): a TestifySec appliance serves its own build of
// every client at /api/tools.
const applianceInstallHint = "on an air-gapped host, download it from your platform's /api/tools"

// suggestDistance is cobra's default SuggestionsMinimumDistance, used for
// flags too so commands and flags suggest alike.
const suggestDistance = 2

// withFlagSuggestion appends the closest flag c accepts to pflag's unknown
// flag error, then the newer-cilock hint. pflag's text stays the first line.
// Hidden flags are never suggested: a deprecated spelling is not
// the one to use.
func withFlagSuggestion(c *cobra.Command, err error) error {
	rest, ok := strings.CutPrefix(err.Error(), pflagUnknownFlag)
	if !ok {
		return err
	}
	typed, _, _ := strings.Cut(rest, "=")
	var names []string
	c.Flags().VisitAll(func(f *pflag.Flag) {
		if !f.Hidden && f.Deprecated == "" {
			names = append(names, f.Name)
		}
	})
	hint := newerCilockHint("--" + typed)
	near := nearest(typed, names)
	if len(near) == 0 {
		return fmt.Errorf("%w\n%s", err, hint)
	}
	for i, n := range near {
		near[i] = "--" + n
	}
	return fmt.Errorf("%w\n\nDid you mean this?\n\t%s\n\n%s", err, strings.Join(near, "\n\t"), hint)
}

// newerCilockHint is the last line of an unknown-flag or unknown-attestor
// error (#14619). A script written for a later cilock fails on an older one
// with exactly that error, and the bare message read like a typo. The hint
// is conditional because this binary cannot know whether the name exists in
// a later release.
func newerCilockHint(name string) string {
	return "If " + name + " is newer than this cilock (" + Version + "), install the latest: " + cilockInstallCommand() + " (" + applianceInstallHint + ")"
}

// nearest returns the candidates within suggestDistance edits of typed, or
// that typed is a prefix of, closest first, then by name.
func nearest(typed string, candidates []string) []string {
	type scored struct {
		name string
		d    int
	}
	var hits []scored
	for _, c := range candidates {
		d := levenshtein(strings.ToLower(typed), strings.ToLower(c))
		if d <= suggestDistance || (typed != "" && strings.HasPrefix(c, typed)) {
			hits = append(hits, scored{c, d})
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].d != hits[j].d {
			return hits[i].d < hits[j].d
		}
		return hits[i].name < hits[j].name
	})
	out := make([]string, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.name)
	}
	return out
}

func levenshtein(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// unknownSubcommand reports `cilock <group> <word>` where <word> names no
// subcommand of a group that runs nothing itself. cobra checks this only for
// the root (legacyArgs) and otherwise prints the group's help and exits 0, so
// a mistyped `cilock policy valdate` looked like success. It parses a fresh
// tree, so the tree that then runs sees each flag exactly once. A Find error
// (cobra's own refusal of an unknown root command) and a flag error are not
// this check's: the run that follows reports each as the usage error it is.
func unknownSubcommand(probe *cobra.Command, args []string) error {
	c, rest, findErr := probe.Find(args)
	if findErr == nil && c != probe && !c.Runnable() && c.HasSubCommands() && c.ParseFlags(rest) == nil {
		if pos := c.Flags().Args(); len(pos) > 0 {
			return unknownGroupWord(c, pos[0])
		}
	}
	return nil
}

// unknownGroupWord is cobra's unknown-command error for word under group c,
// with its suggestions.
func unknownGroupWord(c *cobra.Command, word string) error {
	msg := fmt.Sprintf("%s%q for %q", cobraUnknownCommand, word, c.CommandPath())
	// SuggestionsFor reads the distance as set; only cobra's own root path
	// defaults an unset one to 2 first (findSuggestions).
	if c.SuggestionsMinimumDistance <= 0 {
		c.SuggestionsMinimumDistance = suggestDistance
	}
	if s := c.SuggestionsFor(word); len(s) > 0 {
		msg += "\n\nDid you mean this?\n\t" + strings.Join(s, "\n\t")
	}
	return usageError{fmt.Errorf("%s", msg)}
}
