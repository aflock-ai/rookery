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

package designsignoff

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/attestation/gitobject"
)

func requireCode(t *testing.T, err error, code string, msgAndArgs ...any) {
	t.Helper()
	require.Error(t, err, msgAndArgs...)
	require.Equal(t, code, RefusalCode(err), "%v (case %v)", err, msgAndArgs)
}

func TestValidatePath(t *testing.T) {
	for _, ok := range []string{"specs/plan.md", "a", "a/b-c_d.e/f.md", "ünïcode/x.md"} {
		require.NoError(t, ValidatePath(ok), ok)
	}
	for _, bad := range []string{
		"", "../outside.md", "specs/../../outside.md", "/etc/passwd", "./specs/plan.md",
		"specs//plan.md", "specs/", "specs\\plan.md", ".git/config", "specs/.GIT/config",
		"specs/a\x00b.md", "specs/a\nb.md", "specs/\x7f.md", "specs/\xff.md",
	} {
		requireCode(t, ValidatePath(bad), CodeBadPath, "%q", bad)
	}
}

func TestValidateChoices(t *testing.T) {
	good := strings.Repeat("ab", 32)
	require.NoError(t, ValidateChoices("approve", "approval", "Ada", "ada@example.com", ""))
	require.NoError(t, ValidateChoices("reject", "review", "Ada", "ada@example.com", good))
	for _, c := range []struct{ d, m, n, e, s, code string }{
		{"Approve", "approval", "Ada", "a@b", "", CodeUnknownDecision},
		{"approve", "lgtm", "Ada", "a@b", "", CodeUnknownMeaning},
		{"approve", "approval", " ", "a@b", "", CodeEmptySignerName},
		{"approve", "approval", "Ada", "", "", CodeEmptySignerEmail},
		{"approve", "approval", "Ada", "ada", "", CodeBadSignerEmail},
		{"approve", "approval", "Ada", "a@b@c", "", CodeBadSignerEmail},
		{"approve", "approval", "Ada", "a d@b", "", CodeBadSignerEmail},
		{"approve", "approval", "Ada", "a@b", strings.ToUpper(good), CodeBadSupersedes},
		{"approve", "approval", "Ada", "a@b", good[:63], CodeBadSupersedes},
		{"approve", "approval", "Ada", "a@b", "sha256:" + good, CodeBadSupersedes},
	} {
		requireCode(t, ValidateChoices(c.d, c.m, c.n, c.e, c.s), c.code, "%+v", c)
	}
}

func writeFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "conditions.json")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

func TestLoadConditionsRule(t *testing.T) {
	one := writeFile(t, `[{"id":"C1","text":"PR A lands first.","verifiable":true}]`)
	for _, d := range []string{DecisionApprove, DecisionReject} {
		_, err := LoadConditions(d, one)
		requireCode(t, err, CodeConditionsNotAllowed, d)
	}
	_, err := LoadConditions(DecisionApproveWithConditions, "")
	requireCode(t, err, CodeConditionsMissing)
	_, err = LoadConditions(DecisionApproveWithConditions, writeFile(t, `[]`))
	requireCode(t, err, CodeConditionsMissing)
	_, err = LoadConditions(DecisionApproveWithConditions, filepath.Join(t.TempDir(), "absent.json"))
	requireCode(t, err, CodeBadConditionsFile)
	_, err = LoadConditions(DecisionApproveWithConditions, writeFile(t, "["+strings.Repeat(" ", maxConditionsFile)+"]"))
	requireCode(t, err, CodeBadConditionsFile)

	got, err := LoadConditions(DecisionApproveWithConditions, writeFile(t,
		`[{"id":"C2","text":"b","verifiable":true},{"id":"C1","text":"<a>&","verifiable":false}]`))
	require.NoError(t, err)
	require.Equal(t, []Condition{{"C2", "b", true}, {"C1", "<a>&", false}}, got, "kept in order, text verbatim")
	got, err = LoadConditions(DecisionApprove, "")
	require.NoError(t, err)
	require.NotNil(t, got, "an empty list signs as [], never null")
}

func TestParseConditions(t *testing.T) {
	var many []string
	for i := 1; i <= MaxConditions+1; i++ {
		many = append(many, fmt.Sprintf(`{"id":"C%d","text":"t","verifiable":true}`, i))
	}
	for body, code := range map[string]string{
		`null`:                     CodeBadConditionsFile,
		`{}`:                       CodeBadConditionsFile,
		`[{"id":"C1","text":"a"}]`: CodeBadConditionsFile,
		`[{"id":"C1","text":"a","verifiable":true,"x":1}]`:           CodeBadConditionsFile,
		`[{"id":"C1","text":"a","verifiable":true}] []`:              CodeBadConditionsFile,
		`[{"id":"C1","text":"a","verifiable":"yes"}]`:                CodeBadConditionsFile,
		"[{\"id\":\"C1\",\"text\":\"caf\xe9\",\"verifiable\":true}]": CodeBadConditionsFile,
		// encoding/json decodes a lone surrogate escape to U+FFFD, so valid
		// UTF-8 bytes still become text the author never wrote.
		`[{"id":"C1","text":"\ud800","verifiable":true}]`:                                          CodeBadConditionsFile,
		`[{"id":"C1","text":"a\udfffb","verifiable":true}]`:                                        CodeBadConditionsFile,
		`[{"id":"C1","text":"\ud800\u0041","verifiable":true}]`:                                    CodeBadConditionsFile,
		`[{"id":"C1","text":"\ufffd","verifiable":true}]`:                                          CodeBadConditionsFile,
		`[{"id":"c1","text":"a","verifiable":true}]`:                                               CodeBadConditionID,
		`[{"id":"C0","text":"a","verifiable":true}]`:                                               CodeBadConditionID,
		`[{"id":"C01","text":"a","verifiable":true}]`:                                              CodeBadConditionID,
		`[{"id":"C1","text":"a","verifiable":true},{"id":"C1","text":"b","verifiable":true}]`:      CodeDuplicateConditionID,
		`[{"id":"C1","text":"  ","verifiable":true}]`:                                              CodeEmptyConditionText,
		`[{"id":"C1","text":"` + strings.Repeat("x", MaxConditionText+1) + `","verifiable":true}]`: CodeConditionTextTooLong,
		"[" + strings.Join(many, ",") + "]":                                                        CodeTooManyConditions,
	} {
		_, err := ParseConditions([]byte(body))
		requireCode(t, err, code, "%.80s", body)
	}
	got, err := ParseConditions([]byte(`[{"id":"C1","text":"` + strings.Repeat("x", MaxConditionText) + `","verifiable":true}]`))
	require.NoError(t, err)
	require.Len(t, got[0].Text, MaxConditionText)
	got, err = ParseConditions([]byte("[" + strings.Join(many[:MaxConditions], ",") + "]"))
	require.NoError(t, err)
	require.Len(t, got, MaxConditions)
}

func TestSourceURI(t *testing.T) {
	_, err := SourceURI("")
	requireCode(t, err, CodeNoRemote)
	got, err := SourceURI("https://github.com/testifysec/judge.git")
	require.NoError(t, err)
	require.Equal(t, "git+https://github.com/testifysec/judge", got)
	got, err = SourceURI("https://alice:ghp_secrettoken0123456789@github.com/example/repo.git")
	if err != nil {
		requireCode(t, err, CodeNoRemote)
	} else {
		require.NotContains(t, got, "secret")
	}
}

func predicateFor(content []byte) *Predicate {
	sum := sha256.Sum256(content)
	return &Predicate{Content: string(content), DocBytes: len(content), DocSHA256: hex.EncodeToString(sum[:]),
		Blob: gitobject.ObjectID("blob", content)}
}

func TestCheckContent(t *testing.T) {
	require.NoError(t, CheckContent(predicateFor([]byte("# Thing\n"))))
	require.NoError(t, CheckContent(predicateFor(nil)), "a 0-byte doc is accepted")
	for name, edit := range map[string]func(*Predicate){
		"appended":    func(p *Predicate) { p.Content += "x" },
		"same length": func(p *Predicate) { p.Content = "# Thong\n" },
		"blob":        func(p *Predicate) { p.Blob = strings.Repeat("0", 40) },
		"sha256":      func(p *Predicate) { p.DocSHA256 = strings.Repeat("0", 64) },
		"bytes":       func(p *Predicate) { p.DocBytes++ },
	} {
		p := predicateFor([]byte("# Thing\n"))
		edit(p)
		requireCode(t, CheckContent(p), CodeDigestMismatch, name)
	}
}

// skipWithoutNoFollowWalk: WorkingCopy refuses on Windows, which has no
// openat no-follow walk here.
func skipWithoutNoFollowWalk(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("WorkingCopy refuses on Windows")
	}
}

func TestWorkingCopy(t *testing.T) {
	skipWithoutNoFollowWalk(t)
	root := t.TempDir()
	write := func(rel string, data []byte) {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(root, rel)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(root, rel), data, 0o600))
	}
	write("specs/plan.md", []byte("plan\n"))
	write("real/plan.md", []byte("plan\n"))
	write("big.md", bytes.Repeat([]byte("a"), MaxDocBytes+1))
	require.NoError(t, os.Symlink("plan.md", filepath.Join(root, "specs/link.md")))
	require.NoError(t, os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "linked")))

	got, err := WorkingCopy(root, "specs/plan.md")
	require.NoError(t, err)
	require.Equal(t, []byte("plan\n"), got)
	for path, code := range map[string]string{
		"specs/link.md":  CodePathSymlink, // the file itself, pointing at identical bytes
		"linked/plan.md": CodePathSymlink, // a symlinked parent directory
		"specs":          CodeNotRegularFile,
		"specs/gone.md":  CodeDirtyWorkingCopy,
		"big.md":         CodeDirtyWorkingCopy,
	} {
		_, err := WorkingCopy(root, path)
		requireCode(t, err, code, path)
	}
}

// swapTree is a work tree with specs/plan.md and a decoy other/plan.md.
func swapTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "specs"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "other"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "specs/plan.md"), []byte("plan\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "other/plan.md"), []byte("other\n"), 0o600))
	return root
}

// onOpen runs swap once, just before the walk opens component.
func onOpen(t *testing.T, component string, swap func()) {
	t.Helper()
	restore := beforeWorkingCopyOpen
	t.Cleanup(func() { beforeWorkingCopyOpen = restore })
	beforeWorkingCopyOpen = func(c string) {
		if c == component {
			swap()
		}
	}
}

// The walk opens every component relative to its parent's descriptor and
// never follows a symlink, so a swap at any point in it cannot redirect the
// read: os.Root confines a symlink to the root but follows it, and a check by
// path can be raced between any two steps.
func TestWorkingCopyNeverFollowsASymlinkSwappedInDuringTheWalk(t *testing.T) {
	skipWithoutNoFollowWalk(t)
	t.Run("parent swapped before its open", func(t *testing.T) {
		root := swapTree(t)
		onOpen(t, "specs", func() {
			require.NoError(t, os.Rename(filepath.Join(root, "specs"), filepath.Join(root, "specs.orig")))
			require.NoError(t, os.Symlink("other", filepath.Join(root, "specs")))
		})
		_, err := WorkingCopy(root, "specs/plan.md")
		requireCode(t, err, CodePathSymlink)
	})
	t.Run("file swapped before its open", func(t *testing.T) {
		root := swapTree(t)
		onOpen(t, "specs/plan.md", func() {
			require.NoError(t, os.Remove(filepath.Join(root, "specs/plan.md")))
			require.NoError(t, os.Symlink("../other/plan.md", filepath.Join(root, "specs/plan.md")))
		})
		_, err := WorkingCopy(root, "specs/plan.md")
		requireCode(t, err, CodePathSymlink)
	})
	t.Run("parent swapped after its open", func(t *testing.T) {
		// The walk already holds specs; the file is read through that
		// descriptor, never through the symlink now at the path.
		root := swapTree(t)
		onOpen(t, "specs/plan.md", func() {
			require.NoError(t, os.Rename(filepath.Join(root, "specs"), filepath.Join(root, "specs.orig")))
			require.NoError(t, os.Symlink("other", filepath.Join(root, "specs")))
		})
		got, err := WorkingCopy(root, "specs/plan.md")
		require.NoError(t, err)
		require.Equal(t, []byte("plan\n"), got)
	})
}
