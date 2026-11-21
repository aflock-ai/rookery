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
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/classmap"
)

// Where the change list behind a class scope came from.
const (
	// ChangeListDerived: cilock computed it from the commits being verified.
	ChangeListDerived = "derived"
	// ChangeListUnverified: the caller handed it in. The party being verified
	// can write that file, so it decides nothing it can be trusted for.
	ChangeListUnverified = "unverified"
)

const (
	deriveTimeout   = 2 * time.Minute
	deriveOutputCap = 64 << 20
)

// ChangeListReport is recorded in the verify result beside the verdict so a
// reader can tell a derived change list from one the caller supplied.
type ChangeListReport struct {
	Source   string `json:"source"`
	BaseRef  string `json:"baseRef,omitempty"`
	Base     string `json:"base,omitempty"`
	Head     string `json:"head,omitempty"`
	Complete bool   `json:"complete"`
	Count    int    `json:"count"`
	// Reason says why a derived list is incomplete.
	Reason string `json:"reason,omitempty"`
}

// Unverified reports whether the list came from the caller.
func (r *ChangeListReport) Unverified() bool { return r != nil && r.Source == ChangeListUnverified }

// deriveChangedPaths computes the base..head change list from the git
// repository in dir: base is the merge-base of HEAD and baseRef, head is HEAD.
// A list that cannot be read in full comes back with Complete false (and the
// reason in the report) rather than as an error, because an incomplete list
// makes every class apply, which is the safe direction.
//
// The list describes HEAD, so HEAD must be the commit under verification: one
// of subjects (algorithm:hex, from --subjects) must name HEAD in full. Without
// that the working tree could sit on the base while another commit is verified,
// which yields an empty, complete list and skips that commit's class steps.
func deriveChangedPaths(ctx context.Context, dir, baseRef string, subjects []string) (classmap.Observed, *ChangeListReport) {
	rep := &ChangeListReport{Source: ChangeListDerived, BaseRef: baseRef}
	incomplete := func(format string, a ...any) (classmap.Observed, *ChangeListReport) {
		rep.Complete = false
		rep.Reason = fmt.Sprintf(format, a...)
		return classmap.Observed{Complete: false}, rep
	}
	if baseRef == "" {
		return incomplete("no base ref")
	}
	if strings.HasPrefix(baseRef, "-") {
		return incomplete("base ref %q looks like an option", baseRef)
	}
	ctx, cancel := context.WithTimeout(ctx, deriveTimeout)
	defer cancel()

	head, err := gitOut(ctx, dir, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		return incomplete("cannot resolve HEAD: %v", err)
	}
	rep.Head = strings.TrimSpace(string(head))
	if !subjectNamesCommit(subjects, rep.Head) {
		return incomplete("HEAD %s is not named by --subjects, so the change list is not bound to the commit under verification (pass --subjects sha1:%s for the commit being verified)", rep.Head, rep.Head)
	}
	if _, err := gitOut(ctx, dir, "rev-parse", "--verify", baseRef+"^{commit}"); err != nil {
		return incomplete("cannot resolve base ref %q: %v", baseRef, err)
	}
	mb, err := gitOut(ctx, dir, "merge-base", rep.Head, baseRef)
	if err != nil {
		return incomplete("no merge-base of HEAD and %q (shallow clone or unrelated history): %v", baseRef, err)
	}
	rep.Base = strings.TrimSpace(string(mb))
	if rep.Base == rep.Head {
		// HEAD is the base, or an ancestor of it: the diff of HEAD against
		// itself is empty by construction, so an empty list would claim
		// "nothing changed" about a base nobody checked (testifysec/judge#21674).
		// Refuse it, so class-scoped steps run as if every class changed.
		return incomplete("base ref %q resolves to HEAD or a descendant of it, so it says nothing about what HEAD changed (name the branch the change merges into)", baseRef)
	}
	raw, err := gitOut(ctx, dir, "diff", "--raw", "-z", "-M", "--no-relative", "--ignore-submodules=none", "--no-ext-diff", "--no-textconv", "--no-color", rep.Base, rep.Head)
	if err != nil {
		return incomplete("git diff failed: %v", err)
	}
	changes, err := parseRawDiffZ(raw)
	if err != nil {
		return incomplete("%v", err)
	}
	rep.Complete = true
	rep.Count = len(changes)
	return classmap.Observed{Complete: true, Changes: changes}, rep
}

// subjectNamesCommit reports whether a supplied subject (algorithm:hex) is
// exactly the full commit id, compared case-folded.
func subjectNamesCommit(subjects []string, commit string) bool {
	for _, s := range subjects {
		algo, hex, ok := strings.Cut(s, ":")
		if _, known := subjectDigestAlgorithms[algo]; ok && known && strings.EqualFold(hex, commit) {
			return true
		}
	}
	return false
}

// parseRawDiffZ reads `git diff --raw -z -M` output. Each record is
// ":<modes> <shas> <status>[score]\0<path>\0" and, for a rename, a second path.
// A status this reader does not know makes the whole list unreadable.
func parseRawDiffZ(raw []byte) ([]classmap.Change, error) {
	toks := bytes.Split(raw, []byte{0})
	if n := len(toks); n > 0 && len(toks[n-1]) == 0 {
		toks = toks[:n-1]
	}
	var out []classmap.Change
	for i := 0; i < len(toks); {
		meta := string(toks[i])
		i++
		fields := strings.Fields(meta)
		if !strings.HasPrefix(meta, ":") || len(fields) < 5 {
			return nil, fmt.Errorf("unreadable diff record %q", meta)
		}
		status := fields[4][:1]
		switch status {
		case "A", "M", "D", "T":
			if i >= len(toks) {
				return nil, fmt.Errorf("diff record %q has no path", meta)
			}
			out = append(out, classmap.Change{Path: string(toks[i]), Status: status})
			i++
		case "R":
			if i+1 >= len(toks) {
				return nil, fmt.Errorf("diff record %q has no paths", meta)
			}
			out = append(out, classmap.Change{Path: string(toks[i+1]), OldPath: string(toks[i]), Status: status})
			i += 2
		default:
			return nil, fmt.Errorf("diff status %q is not one this verifier reads", fields[4])
		}
	}
	return out, nil
}

// defaultBaseRef returns the remote default branch: what origin/HEAD points
// at, else origin/main or origin/master when one exists.
func defaultBaseRef(ctx context.Context, dir string) (string, bool) {
	if out, err := gitOut(ctx, dir, "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"); err == nil {
		if ref := strings.TrimSpace(string(out)); ref != "" {
			return ref, true
		}
	}
	for _, ref := range []string{"refs/remotes/origin/main", "refs/remotes/origin/master"} {
		if _, err := gitOut(ctx, dir, "rev-parse", "--verify", "--quiet", ref+"^{commit}"); err == nil {
			return ref, true
		}
	}
	return "", false
}

// gitOut runs one fixed git subcommand. --no-replace-objects keeps a local
// refs/replace/<commit> from substituting another commit's tree for the one
// being verified: rev-parse would still print the original id while diff read
// the replacement and returned an empty, complete list.
func gitOut(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"--no-optional-locks", "--no-replace-objects"}, args...)...) //nolint:gosec // fixed git subcommands; the ref is validated by the caller
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &stdout, limit: deriveOutputCap}
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("git %s: %s", args[0], msg)
	}
	return stdout.Bytes(), nil
}

// limitedBuffer fails the write past limit, so a huge diff stops the command
// and the list is reported incomplete instead of exhausting memory.
type limitedBuffer struct {
	buf   *bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.limit {
		return 0, fmt.Errorf("output larger than %d bytes", l.limit)
	}
	return l.buf.Write(p)
}
