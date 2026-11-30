// jade:ring local

// Copyright 2026 The Rookery Contributors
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

package secretscan

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A diff scan reports only the secrets the change ADDS
// (docs/design/planned/cred-leak-added-lines.md): a finding the same path's
// earlier content also yields is not reported. It used to pick the changed
// paths and then report every finding in each one, so
// a go.sum edit re-reported every keyword-adjacent checksum main already
// carried, and #24545 got 25 findings on lines it never touched.

// addedLinesRepo commits base content for path, returns the repo and base.
func addedLinesRepo(t *testing.T, files map[string]string) (dir, base string) {
	t.Helper()
	requireGit(t)
	dir = t.TempDir()
	gitRun(t, dir, "init", "-q", "-b", "main", ".")
	writeFiles(t, dir, files)
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "base")
	return dir, gitRun(t, dir, "rev-parse", "HEAD")
}

func findingLines(a *Attestor) []int {
	out := make([]int, 0, len(a.Findings))
	for _, f := range a.Findings {
		out = append(out, f.Line)
	}
	return out
}

// TestDiffScopeDoesNotReportUnchangedLinesOfAnEditedFile is the #24545 case: an
// edit elsewhere in a file whose old lines hold a secret reports nothing, in
// the commit, the index and the working tree alike.
func TestDiffScopeDoesNotReportUnchangedLinesOfAnEditedFile(t *testing.T) {
	old := "line one\ntoken=" + scopePAT + "\nline three\n"
	dir, base := addedLinesRepo(t, map[string]string{"go.sum": old})

	writeFiles(t, dir, map[string]string{"go.sum": old + "example.com/clean v1.0.0 h1:abc=\n"})
	gitRun(t, dir, "commit", "-q", "-am", "committed edit")
	writeFiles(t, dir, map[string]string{"go.sum": old + "example.com/clean v1.0.0 h1:abc=\nstaged line\n"})
	gitRun(t, dir, "add", "go.sum")
	writeFiles(t, dir, map[string]string{"go.sum": old + "example.com/clean v1.0.0 h1:abc=\nstaged line\non disk only\n"})

	scan := runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))
	require.Empty(t, findingLocations(scan), "a secret main already carries is not this change's")
	require.Equal(t, 3, scan.Scope.FilesScanned, "commit, index and disk were each read")
	require.Equal(t, LinesAdded, scan.Scope.Lines)
	commit := gitRun(t, dir, "rev-parse", "HEAD")
	baseBlob := gitRun(t, dir, "rev-parse", base+":go.sum")
	require.Equal(t, map[string][]string{
		"commit:" + commit + ":go.sum": {baseBlob},
		"index:go.sum":                 {baseBlob},
		"file:go.sum":                  {baseBlob},
	}, scan.Scope.Baselines, "each subject names the blobs it was compared against")
}

// TestDiffScopeReportsASecretAddedToAnEditedFileAtItsLine: the new secret is
// found, at its own line, and the old one beside it is not.
func TestDiffScopeReportsASecretAddedToAnEditedFileAtItsLine(t *testing.T) {
	old := "a\nold=" + scopePAT + "\nc\n"
	dir, base := addedLinesRepo(t, map[string]string{"cfg.env": old})
	newPAT := "ghp_" + "zyxwvutsrq0987654321" + "ABCDEFGHIJ123456"
	writeFiles(t, dir, map[string]string{"cfg.env": old + "d\nnew=" + newPAT + "\n"})
	gitRun(t, dir, "commit", "-q", "-am", "add a secret")
	commit := gitRun(t, dir, "rev-parse", "HEAD")

	scan := runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))
	require.Equal(t, []string{"file:cfg.env"}, findingLocations(scan))
	require.Equal(t, []int{5}, findingLines(scan), "file:line names the added line")
	require.Contains(t, subjectKeys(scan), "file:cfg.env")
	require.NotContains(t, subjectKeys(scan), "commit:"+commit+":cfg.env", "identical bytes are scanned once")
}

// TestDiffScopeReportsASecretAddedInARenamedFile: a rename is a deletion and an
// addition, so nothing in the new path has a baseline.
func TestDiffScopeReportsASecretAddedInARenamedFile(t *testing.T) {
	body := strings.Repeat("setting_name_that_is_long=a perfectly ordinary value\n", 20)
	dir, base := addedLinesRepo(t, map[string]string{"old/name.env": body})
	writeFiles(t, dir, map[string]string{"new/name.env": body + "SECRET=" + scopePAT + "\n"})
	gitRun(t, dir, "rm", "-q", "old/name.env")
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "rename and leak")
	require.Contains(t, gitRun(t, dir, "diff", "--name-status", "-M", base, "HEAD"), "R",
		"git must see a rename, or this test proves nothing")

	scan := runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))
	require.Equal(t, []string{"file:new/name.env"}, findingLocations(scan))
	require.Equal(t, []int{21}, findingLines(scan))
	require.NotContains(t, scan.Scope.Baselines, "file:new/name.env", "a new path has no baseline: every finding was reported")
}

// TestDiffScopeBinaryFiles: a binary result is skipped as it always was, and a
// binary BASELINE is never trusted to vouch a secret is old, because nobody
// scanned it: text replacing a binary that carried the secret reports it.
func TestDiffScopeBinaryFiles(t *testing.T) {
	binWithSecret := "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\nSECRET=" + scopePAT + "\n"
	dir, base := addedLinesRepo(t, map[string]string{"blob.dat": binWithSecret})

	writeFiles(t, dir, map[string]string{
		"blob.dat": "SECRET=" + scopePAT + "\n",
		"new.bin":  "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00" + scopePAT,
	})
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "binary to text")

	scan := runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))
	require.Equal(t, []string{"file:blob.dat"}, findingLocations(scan),
		"the binary baseline was never scanned, so it vouches for nothing; the new binary is skipped")
	require.NotContains(t, subjectKeys(scan), "file:new.bin")
	require.NotContains(t, scan.Scope.Baselines, "file:blob.dat", "an unscannable baseline is not recorded as one")
}

// TestDiffScopeReportsAReplacedPrivateKey: a multi-line secret whose BEGIN and
// END lines are unchanged is still found: the new key is a different secret.
func TestDiffScopeReportsAReplacedPrivateKey(t *testing.T) {
	key := func(body string) string {
		return "-----BEGIN RSA PRIVATE KEY-----\n" + body + "-----END RSA PRIVATE KEY-----\n"
	}
	oldBody := strings.Repeat("MIIEowIBAAKCAQEAoldoldoldoldoldoldoldold\n", 3)
	newBody := strings.Repeat("MIIEpAIBAAKCAQEAnewnewnewnewnewnewnewnew\n", 3)
	dir, base := addedLinesRepo(t, map[string]string{"id_rsa": "header\n" + key(oldBody)})
	before := runScanOnly(t, dir, WithScope("tree"), WithScanAttestations(false))
	require.NotEmpty(t, before.Findings, "the fixture must be a key the rules find, or this test proves nothing")

	writeFiles(t, dir, map[string]string{"id_rsa": "header\n" + key(newBody)})
	gitRun(t, dir, "commit", "-q", "-am", "rotate in a new key")

	scan := runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))
	require.Equal(t, []string{"file:id_rsa"}, findingLocations(scan))
	require.Equal(t, []int{2}, findingLines(scan), "reported where the key starts")
}

// TestDiffScopeEncodedSecrets: a finding in decoded content is compared by the
// decoded secret, like any other.
func TestDiffScopeEncodedSecrets(t *testing.T) {
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte("token=" + s)) }
	old := "blob: " + enc(scopePAT) + "\n"
	dir, base := addedLinesRepo(t, map[string]string{"data.txt": old})
	before := runScanOnly(t, dir, WithScope("tree"), WithScanAttestations(false))
	require.NotEmpty(t, before.Findings, "the encoded fixture must be found, or this test proves nothing")

	writeFiles(t, dir, map[string]string{"data.txt": old + "unrelated\n"})
	gitRun(t, dir, "commit", "-q", "-am", "edit beside an old encoded secret")
	scan := runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))
	require.Empty(t, findingLocations(scan), "an encoded secret on an unchanged line is main's")

	newPAT := "ghp_" + "zyxwvutsrq0987654321" + "ABCDEFGHIJ123456"
	writeFiles(t, dir, map[string]string{"data.txt": old + "unrelated\nmore: " + enc(newPAT) + "\n"})
	gitRun(t, dir, "commit", "-q", "-am", "add an encoded secret")
	scan = runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))
	require.NotEmpty(t, scan.Findings, "an encoded secret on an added line is found")
	for _, f := range scan.Findings {
		require.Equal(t, "file:data.txt", f.Location)
	}
}

// TestDiffScopeReportsAKeyAssembledFromOldLines: every line of the new key is
// already in the base, only in an order that is not a key. The secret is new,
// so it is reported; a line-by-line comparison called every line old.
func TestDiffScopeReportsAKeyAssembledFromOldLines(t *testing.T) {
	begin, end := "-----BEGIN RSA PRIVATE KEY-----\n", "-----END RSA PRIVATE KEY-----\n"
	body := strings.Repeat("MIIEowIBAAKCAQEAoldoldoldoldoldoldoldold\n", 3)
	dir, base := addedLinesRepo(t, map[string]string{"pem.txt": end + body + begin})
	before := runScanOnly(t, dir, WithScope("tree"), WithScanAttestations(false))
	require.Empty(t, before.Findings, "the base must hold the lines but no key, or this test proves nothing")

	writeFiles(t, dir, map[string]string{"pem.txt": begin + body + end})
	gitRun(t, dir, "commit", "-q", "-am", "reorder into a key")
	scan := runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))
	require.Equal(t, []string{"file:pem.txt"}, findingLocations(scan))
}

// TestDiffScopeIgnoresLineEndingConversion: git stores LF and checks out CRLF
// under eol=crlf, so every line on disk differs from the base blob byte for
// byte. The secret on an untouched line is still the base's.
func TestDiffScopeIgnoresLineEndingConversion(t *testing.T) {
	dir, base := addedLinesRepo(t, map[string]string{
		".gitattributes": "*.env text eol=crlf\n",
		"cfg.env":        "a=1\ntoken=" + scopePAT + "\n",
	})
	require.NoError(t, os.Remove(filepath.Join(dir, "cfg.env")))
	gitRun(t, dir, "checkout", "--", "cfg.env")
	onDisk, err := os.ReadFile(filepath.Join(dir, "cfg.env"))
	require.NoError(t, err)
	require.Contains(t, string(onDisk), "\r\n", "the checkout must convert line endings, or this test proves nothing")

	writeFiles(t, dir, map[string]string{"cfg.env": string(onDisk) + "b=2\r\n"})
	scan := runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))
	require.Empty(t, findingLocations(scan))
	require.Contains(t, subjectKeys(scan), "file:cfg.env")
}

// TestDiffScopeReportsASecretAMergeRestoresThatTheBaseRemoved: the branch
// forked before main removed a secret, a merge brings it back in a file that
// differs from both parents, and a later commit removes it again. The branch
// parent still held it, so comparing with parents reported nothing; the base
// does not hold it, and the base is the only baseline.
func TestDiffScopeReportsASecretAMergeRestoresThatTheBaseRemoved(t *testing.T) {
	withSecret := "a=1\ntoken=" + scopePAT + "\n"
	dir, _ := addedLinesRepo(t, map[string]string{"cfg.env": withSecret})
	gitRun(t, dir, "checkout", "-q", "-b", "side")
	writeFiles(t, dir, map[string]string{"other.txt": "unrelated\n"})
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "side: unrelated")
	gitRun(t, dir, "checkout", "-q", "main")
	writeFiles(t, dir, map[string]string{"cfg.env": "a=1\n"})
	gitRun(t, dir, "commit", "-q", "-am", "main: remove the secret")
	base := gitRun(t, dir, "rev-parse", "HEAD")

	gitRun(t, dir, "checkout", "-q", "side")
	gitRun(t, dir, "merge", "-q", "--no-commit", "--no-ff", "main")
	writeFiles(t, dir, map[string]string{"cfg.env": withSecret + "b=2\n"})
	gitRun(t, dir, "add", "cfg.env")
	gitRun(t, dir, "commit", "-q", "-m", "merge main, restoring the secret")
	merge := gitRun(t, dir, "rev-parse", "HEAD")
	writeFiles(t, dir, map[string]string{"cfg.env": "a=1\nb=2\n"})
	gitRun(t, dir, "commit", "-q", "-am", "remove it again")

	scan := runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))
	require.Equal(t, []string{"commit:" + merge + ":cfg.env"}, findingLocations(scan))
}

// TestDiffScopeIgnoresASecretTheBaseHadThatTheBranchRemovedAndRestored: the
// restoring commit's parent lacks the secret, but the base has it, and the
// base is the baseline.
func TestDiffScopeIgnoresASecretTheBaseHadThatTheBranchRemovedAndRestored(t *testing.T) {
	withSecret := "a=1\ntoken=" + scopePAT + "\n"
	dir, base := addedLinesRepo(t, map[string]string{"cfg.env": withSecret})
	writeFiles(t, dir, map[string]string{"cfg.env": "a=1\n"})
	gitRun(t, dir, "commit", "-q", "-am", "remove")
	writeFiles(t, dir, map[string]string{"cfg.env": withSecret + "b=2\n"})
	gitRun(t, dir, "commit", "-q", "-am", "restore and add")
	writeFiles(t, dir, map[string]string{"cfg.env": withSecret + "b=3\n"})
	gitRun(t, dir, "commit", "-q", "-am", "edit another line")

	scan := runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))
	require.Empty(t, findingLocations(scan), "the base carries this secret")
}

// TestDiffScopeReportsASecondCopyOfAnOldSecret: the change keeps a token the
// base has and adds another copy of it, say into a log message. The new copy
// is a new exposure, so the secret is reported.
func TestDiffScopeReportsASecondCopyOfAnOldSecret(t *testing.T) {
	old := "a=1\ntoken=" + scopePAT + "\n"
	dir, base := addedLinesRepo(t, map[string]string{"run.sh": old})
	writeFiles(t, dir, map[string]string{"run.sh": old + "echo using token " + scopePAT + "\n"})
	gitRun(t, dir, "commit", "-q", "-am", "log the token")

	scan := runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))
	require.Equal(t, []string{"file:run.sh"}, findingLocations(scan))

	writeFiles(t, dir, map[string]string{"run.sh": old + "b=2\n"})
	gitRun(t, dir, "commit", "-q", "-am", "drop the log line")
	scan = runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))
	require.Equal(t, []string{"commit:" + gitRun(t, dir, "rev-parse", "HEAD~1") + ":run.sh"}, findingLocations(scan),
		"the pushed commit that carried two copies is still reported; the tip, with one, is not")
}

// TestDiffScopeReportsAnEncodedCopyOfAnOldSecret: the copy the change adds is
// base64 of the token the base already holds in plain text. The decoded layer
// matches the same secret, so the read carries two copies to the base's one.
func TestDiffScopeReportsAnEncodedCopyOfAnOldSecret(t *testing.T) {
	old := "a=1\ntoken=" + scopePAT + "\n"
	dir, base := addedLinesRepo(t, map[string]string{"run.sh": old})
	enc := base64.StdEncoding.EncodeToString([]byte("token=" + scopePAT))
	writeFiles(t, dir, map[string]string{"run.sh": old + "blob: " + enc + "\n"})
	gitRun(t, dir, "commit", "-q", "-am", "add an encoded copy")

	scan := runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))
	require.Equal(t, []string{"file:run.sh"}, findingLocations(scan))
}

// TestWithoutBaselineFindings pins the identity: rule and fingerprint, never
// the line.
func TestWithoutBaselineFindings(t *testing.T) {
	id := func(rule, fp string) string { return findingIdentity(Finding{RuleID: rule, Fingerprint: fp}) }
	old := map[string]int{id("r", "f1"): 1}
	counts := map[string]int{id("r", "f1"): 1, id("r", "f2"): 1, id("other", "f1"): 1}
	kept := withoutBaselineFindings([]Finding{
		{RuleID: "r", Fingerprint: "f1", Line: 2},
		{RuleID: "r", Fingerprint: "f2", Line: 2},
		{RuleID: "other", Fingerprint: "f1", Line: 2},
	}, counts, old)
	require.Equal(t, []Finding{{RuleID: "r", Fingerprint: "f2", Line: 2}, {RuleID: "other", Fingerprint: "f1", Line: 2}}, kept)
	more := withoutBaselineFindings([]Finding{{RuleID: "r", Fingerprint: "f1", Line: 2}}, map[string]int{id("r", "f1"): 2}, old)
	require.Len(t, more, 1, "two copies where the base had one is a new exposure")
	require.True(t, isSubset(nil, []string{"a"}))
	require.True(t, isSubset([]string{"a"}, []string{"a", "b"}))
	require.False(t, isSubset([]string{"c"}, []string{"a", "b"}))
}

// TestDiffScopeComparesABaselineUnderItsOwnPath: a custom config can exempt a
// marked line in one path only, so one base blob yields a finding under one
// path and none under the other. Removing the marker in the exempt path makes
// the secret reportable there, whichever path is read first.
func TestDiffScopeComparesABaselineUnderItsOwnPath(t *testing.T) {
	for _, tc := range []struct{ exempt, other string }{{"z.env", "a.env"}, {"a.env", "z.env"}} {
		t.Run(tc.exempt, func(t *testing.T) {
			marked := "key " + e3Other + " EXAMPLE\n"
			dir, base := addedLinesRepo(t, map[string]string{tc.exempt: marked, tc.other: marked})
			cfg := writeGitleaksConfig(t, e3Rule+`
[[allowlists]]
condition = "AND"
paths = ['''^`+strings.ReplaceAll(tc.exempt, ".", `\.`)+`$''']
regexTarget = "line"
regexes = ['''EXAMPLE''']
`)
			writeFiles(t, dir, map[string]string{
				tc.exempt: "key " + e3Other + "\n",
				tc.other:  marked + "more\n",
			})
			gitRun(t, dir, "commit", "-q", "-am", "drop the marker in the exempt path")
			scan := runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false), WithConfigPath(cfg))
			require.Equal(t, []string{"file:" + tc.exempt}, findingLocations(scan),
				"the exempt path's baseline yields nothing under its own path, so the unmarked secret is new there")
		})
	}
}
