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

// Path syntax, conditions, choices, the working copy and the content check
// are tested in attestation/designsignoff; the verified object chain in
// attestation/gitobject. This file tests the attestor end to end on real
// repositories.

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tekuri "github.com/santhosh-tekuri/jsonschema/v5"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	ds "github.com/aflock-ai/rookery/attestation/designsignoff"
)

const docPath = "specs/plans/thing.md"

var docText = []byte("# Thing\n\nApproved text with \"quotes\", $(rm -rf /), {{.Secret}}, `ticks` and \x1b[31mred\x1b[0m.\n")

// run executes the git binary in dir with no user or system config.
func run(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v: %s", args, out)
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, data, 0o644))
}

// newRepo makes a repository with origin set and docPath committed.
func newRepo(t *testing.T, content []byte) string {
	t.Helper()
	dir := t.TempDir()
	run(t, dir, "init", "-q", "-b", "main")
	run(t, dir, "remote", "add", "origin", "https://github.com/example/repo.git")
	write(t, filepath.Join(dir, docPath), content)
	run(t, dir, "add", "-A")
	run(t, dir, "commit", "-q", "-m", "doc")
	return dir
}

func configured(mut ...func(*Attestor)) *Attestor {
	a := New()
	a.cfgPaths = []string{docPath}
	a.cfgSignerName = "Cole Kennedy"
	a.cfgSignerEmail = "cole@example.com"
	a.now = func() time.Time { return time.Date(2026, 11, 1, 17, 0, 0, 123, time.UTC) }
	for _, m := range mut {
		m(a)
	}
	return a
}

// attest runs Attest as `cilock attest --human -d <dir>` would: the working
// dir set, the human signer recorded.
func attest(t *testing.T, dir string, a *Attestor, human bool) error {
	t.Helper()
	opts := []attestation.AttestationContextOption{attestation.WithWorkingDir(dir)}
	if human {
		opts = append(opts, attestation.WithHumanSigner())
	}
	ctx, err := attestation.NewContext("design-signoff", []attestation.Attestor{a}, opts...)
	require.NoError(t, err)
	return a.Attest(ctx)
}

func requireCode(t *testing.T, err error, code string) {
	t.Helper()
	require.Error(t, err)
	require.Equal(t, code, ds.RefusalCode(err), "%v", err)
}

func TestSignsCommittedDocWithRealDigests(t *testing.T) {
	dir := newRepo(t, docText)
	t.Chdir(t.TempDir()) // the process cwd is not the working dir, as with cilock -d
	a := configured()
	require.NoError(t, attest(t, dir, a, true))

	// Expected values come from the git binary and the standard library.
	commit := run(t, dir, "rev-parse", "HEAD")
	blob := run(t, dir, "rev-parse", "HEAD:"+docPath)
	require.Equal(t, blob, run(t, dir, "hash-object", docPath))
	sum := sha256.Sum256(docText)
	wantSHA := hex.EncodeToString(sum[:])

	require.Equal(t, ds.Predicate{
		Source:     ds.Source{URI: "git+https://github.com/example/repo", Digest: ds.SourceDigest{GitCommit: commit}},
		Path:       docPath,
		Blob:       blob,
		DocSHA256:  wantSHA,
		DocBytes:   len(docText),
		Content:    string(docText),
		Decision:   "approve",
		Meaning:    "approval",
		Conditions: []ds.Condition{},
		Answers:    []ds.Answer{},
		Signer:     ds.Signer{Name: "Cole Kennedy", Email: "cole@example.com", Kind: "human"},
		SignedAt:   "2026-11-01T17:00:00Z",
	}, a.Predicate)
	require.Equal(t, map[string]cryptoutil.DigestSet{
		"doc:" + docPath: {
			{Hash: crypto.SHA256}:             wantSHA,
			{Hash: crypto.SHA1, GitOID: true}: "gitoid:blob:sha1:" + blob,
		},
		"commithash:" + commit: {{Hash: crypto.SHA1}: commit},
	}, a.Subjects())

	// signedAt moves to signing time; the hostile text round-trips exactly.
	a.now = func() time.Time { return time.Date(2026, 11, 1, 17, 4, 0, 0, time.UTC) }
	require.NoError(t, a.CheckBeforeSigning())
	require.Equal(t, "2026-11-01T17:04:00Z", a.SignedAt)
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	var back ds.Predicate
	require.NoError(t, json.Unmarshal(raw, &back))
	require.Equal(t, a.Predicate, back)

	a.Content = strings.Replace(a.Content, "Thing", "Thong", 1)
	requireCode(t, a.CheckBeforeSigning(), ds.CodeDigestMismatch)
}

func TestRefusesWithoutTheHumanSignerBeforeReadingAnything(t *testing.T) {
	a := configured()
	a.repo = func(string) repo { t.Fatal("the repository was read for a run with no human signer"); return nil }
	requireCode(t, attest(t, t.TempDir(), a, false), ds.CodeNotHuman)
}

func TestRefusesAnythingButExactlyOnePath(t *testing.T) {
	dir := newRepo(t, docText)
	for _, paths := range [][]string{nil, {docPath, "specs/other.md"}} {
		requireCode(t, attest(t, dir, configured(func(a *Attestor) { a.cfgPaths = paths }), true), ds.CodeNotOneDoc)
	}
}

func TestRefusalsFromTheRepository(t *testing.T) {
	for name, c := range map[string]struct {
		setup func(t *testing.T, dir string)
		mut   func(a *Attestor)
		code  string
	}{
		"edited after commit": {func(t *testing.T, dir string) { write(t, filepath.Join(dir, docPath), []byte("edit\n")) }, nil, ds.CodeDirtyWorkingCopy},
		"edit staged only": {func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, docPath), []byte("edit\n"))
			run(t, dir, "add", docPath)
		}, nil, ds.CodeDirtyWorkingCopy},
		"absent at commit": {nil, func(a *Attestor) { a.cfgPaths = []string{"specs/later.md"} }, ds.CodePathAbsent},
		"symlink at commit": {func(t *testing.T, dir string) {
			require.NoError(t, os.Symlink("thing.md", filepath.Join(dir, "specs/plans/link.md")))
			run(t, dir, "add", "-A")
			run(t, dir, "commit", "-q", "-m", "link")
		}, func(a *Attestor) { a.cfgPaths = []string{"specs/plans/link.md"} }, ds.CodePathSymlink},
		"submodule": {func(t *testing.T, dir string) {
			run(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+run(t, dir, "rev-parse", "HEAD")+",specs/sub")
			run(t, dir, "commit", "-q", "-m", "sub")
		}, func(a *Attestor) { a.cfgPaths = []string{"specs/sub"} }, ds.CodePathSubmodule},
		"directory":      {nil, func(a *Attestor) { a.cfgPaths = []string{"specs"} }, ds.CodeNotRegularFile},
		"no origin":      {func(t *testing.T, dir string) { run(t, dir, "remote", "remove", "origin") }, nil, ds.CodeNoRemote},
		"unknown commit": {nil, func(a *Attestor) { a.cfgCommit = "no-such-branch" }, ds.CodeBadCommit},
		"option commit":  {nil, func(a *Attestor) { a.cfgCommit = "--output=/tmp/x" }, ds.CodeBadCommit},
	} {
		t.Run(name, func(t *testing.T) {
			dir := newRepo(t, docText)
			if c.setup != nil {
				c.setup(t, dir)
			}
			a := configured()
			if c.mut != nil {
				c.mut(a)
			}
			requireCode(t, attest(t, dir, a, true), c.code)
		})
	}
	requireCode(t, attest(t, newRepo(t, []byte("caf\xe9\n")), configured(), true), ds.CodeNotUTF8)
	requireCode(t, attest(t, newRepo(t, bytes.Repeat([]byte("a"), ds.MaxDocBytes+1)), configured(), true), ds.CodeOverOneMiB)
}

// The 1 MiB rule counts raw bytes, but encoding/json writes '<' as a six-byte
// \u003c escape, so a doc under it can serialize past cilock's statement
// limit. The attestor measures the predicate it will emit and refuses in
// Attest, before the browser login opens, never after the signer approved
// (design section 3.3).
func TestRefusesAPredicateThatSerializesPastTheStatementLimit(t *testing.T) {
	err := attest(t, newRepo(t, bytes.Repeat([]byte("<"), ds.MaxDocBytes)), configured(), true)
	requireCode(t, err, CodeStatementTooLarge)

	a := configured()
	require.NoError(t, attest(t, newRepo(t, bytes.Repeat([]byte("<"), 600<<10)), a, true))
	out, err := json.Marshal(&a.Predicate)
	require.NoError(t, err)
	require.Greater(t, len(out), 3<<20, "600 KiB of '<' serializes to about 3.5 MiB")
	require.LessOrEqual(t, len(out), MaxStatementBytes)
}

func TestReadsTheNamedCommitFromASubdirectory(t *testing.T) {
	dir := newRepo(t, docText)
	first := run(t, dir, "rev-parse", "HEAD")
	write(t, filepath.Join(dir, "other.txt"), []byte("x\n"))
	run(t, dir, "add", "-A")
	run(t, dir, "commit", "-q", "-m", "other")
	a := configured(func(a *Attestor) { a.cfgCommit = first[:12] })
	require.NoError(t, attest(t, filepath.Join(dir, "specs"), a, true))
	require.Equal(t, first, a.Source.Digest.GitCommit)
}

func TestConditionsFileIsResolvedAgainstTheWorkingDir(t *testing.T) {
	dir := newRepo(t, docText)
	write(t, filepath.Join(dir, "conditions.json"), []byte(`[{"id":"C1","text":"PR A first.","verifiable":true}]`))
	t.Chdir(t.TempDir())
	a := configured(func(a *Attestor) {
		a.cfgDecision = ds.DecisionApproveWithConditions
		a.cfgConditions = "conditions.json"
	})
	require.NoError(t, attest(t, dir, a, true))
	require.Equal(t, []ds.Condition{{ID: "C1", Text: "PR A first.", Verifiable: true}}, a.Conditions)
}

func TestAnswersAreCheckedAgainstTheSignedText(t *testing.T) {
	doc := []byte("# Plan\n\n## Decisions for Cole\n\n1. **D-1.** Fold. Recommended.\n2. **D-2.** Keep v0.1. Recommended.\n")
	dir := newRepo(t, doc)
	write(t, filepath.Join(dir, "answers.json"), []byte(`[{"id":"D-2","choice":"defer","note":"Later."},{"id":"D-1","choice":"recommended","note":""}]`))
	a := configured(func(a *Attestor) { a.cfgAnswers = "answers.json" })
	require.NoError(t, attest(t, dir, a, true))
	require.Equal(t, []ds.Answer{{ID: "D-1", Choice: "recommended", Note: ""}, {ID: "D-2", Choice: "defer", Note: "Later."}}, a.Answers)

	requireCode(t, attest(t, dir, configured(), true), ds.CodeAnswersMissing)
	require.NoError(t, attest(t, dir, configured(func(a *Attestor) { a.cfgDecision = ds.DecisionReject }), true))
	write(t, filepath.Join(dir, "unknown.json"), []byte(`[{"id":"D-3","choice":"recommended","note":""}]`))
	requireCode(t, attest(t, dir, configured(func(a *Attestor) { a.cfgAnswers = "unknown.json" }), true), ds.CodeUnknownAnswerID)
	requireCode(t, attest(t, newRepo(t, []byte("## Decisions for Cole\n\n1. Unmarked.\n")), configured(), true), ds.CodeDecisionsUnmarked)
}

func TestSchemaRequiresEveryFieldAndRejectsExtras(t *testing.T) {
	a := configured(func(a *Attestor) { a.cfgSupersedes = strings.Repeat("0", 64) })
	require.NoError(t, attest(t, newRepo(t, docText), a, true))
	schemaJSON, err := json.Marshal(a.Schema())
	require.NoError(t, err)
	c := tekuri.NewCompiler()
	require.NoError(t, c.AddResource("s.json", bytes.NewReader(schemaJSON)))
	sch, err := c.Compile("s.json")
	require.NoError(t, err)
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	decode := func() map[string]any {
		var m map[string]any
		require.NoError(t, json.Unmarshal(raw, &m))
		return m
	}
	require.NoError(t, sch.Validate(decode()), "the real predicate fails its own schema")
	extra, nested, bad := decode(), decode(), decode()
	extra["approvedBy"] = "someone"
	nested["signer"].(map[string]any)["role"] = "admin"
	bad["decision"] = "maybe"
	for name, m := range map[string]map[string]any{"extra field": extra, "extra signer field": nested, "unknown decision": bad} {
		require.Error(t, sch.Validate(m), name)
	}
	for field := range decode() {
		m := decode()
		delete(m, field)
		require.Error(t, sch.Validate(m), "missing %s", field)
	}
}

func TestRegisteredUnderTheDesignedNameAndType(t *testing.T) {
	a, err := attestation.GetAttestor(Name)
	require.NoError(t, err)
	require.Equal(t, "https://testifysec.com/attestations/design-signoff/v0.1", a.Type())
	require.Equal(t, attestation.PreMaterialRunType, a.RunType())
}
