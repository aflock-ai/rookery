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
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// misplacedCilockFlags returns the tokens at the head of the wrapped argv
// (everything after `--`) that name one of this command's own long flags,
// together with the value token each one would have consumed, and the argv
// with those tokens taken out (what the wrapped command should have been).
// Scanning stops at the first token that is not a flag, because from there on the tokens
// belong to the wrapped program: `cilock run -- go test -v` must not be
// reported, while `cilock run -- --step build go test` must.
//
// Only long flags are matched. Wrapped tools share short spellings such as
// -v and -o, so a short token at the head of the argv is ambiguous in a way a
// cilock long flag name is not (#6034, decision 4).
func misplacedCilockFlags(fs *pflag.FlagSet, wrapped []string) (flags, moved, rest []string) {
	i := 0
	for ; i < len(wrapped); i++ {
		tok := wrapped[i]
		if !strings.HasPrefix(tok, "--") || tok == "--" {
			break
		}
		name, _, hasValue := strings.Cut(strings.TrimPrefix(tok, "--"), "=")
		f := fs.Lookup(name)
		if f == nil {
			rest = append(rest, tok)
			continue
		}
		flags = append(flags, "--"+name)
		moved = append(moved, tok)
		if !hasValue && f.NoOptDefVal == "" && i+1 < len(wrapped) {
			i++
			moved = append(moved, wrapped[i])
		}
	}
	rest = append(rest, wrapped[i:]...)
	return flags, moved, rest
}

// warnCilockFlagsAfterDash prints one warning on stderr when the wrapped argv
// starts with cilock's own long flags, naming them and the corrected command.
// It never refuses: decision 4 of the actionable-hints design keeps the run
// going, because the wrapped tool may legitimately take the same spelling.
func warnCilockFlagsAfterDash(cmd *cobra.Command, args []string) {
	dash := cmd.ArgsLenAtDash()
	if dash < 0 || dash > len(args) {
		return
	}
	wrapped := args[dash:]
	flags, moved, rest := misplacedCilockFlags(cmd.Flags(), wrapped)
	if len(flags) == 0 {
		return
	}
	quoted := func(toks []string) string {
		out := make([]string, len(toks))
		for i, t := range toks {
			out[i] = dashArgvWord(t)
		}
		return strings.Join(out, " ")
	}
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
		"warning: %s after -- is passed to the wrapped command, not to cilock. Put cilock flags before --:\n  %s ... %s -- %s\n",
		strings.Join(flags, ", "), cmd.CommandPath(), quoted(moved), quoted(rest))
}

// dashArgvWord renders one argv token so it can be pasted back into a shell,
// quoting it when it holds anything outside a conservative safe set. The
// tokens are the user's own argv, but they reach a terminal, so control bytes
// are escaped rather than printed raw.
func dashArgvWord(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./=:,+@%", r))
	}) < 0 {
		return s
	}
	return strconv.Quote(s)
}
