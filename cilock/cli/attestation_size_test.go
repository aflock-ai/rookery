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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/workflow"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/aflock-ai/rookery/plugins/attestors/material"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/stretchr/testify/require"
)

// =====================================================================
// --max-attestation-bytes
// =====================================================================
//
// Since #9276 the local ring's push-tests attestation carried the whole
// `go test -json` stream: 45.6 MB and 47.1 MB per envelope, measured
// 2026-09-15. The platform parses every envelope matching a commit three
// times per push evaluation at ~0.4 s/MB (0.95 s median with no large
// envelope; 18.6 s with one 45 MB envelope; 32 s with two) against a 25 s
// edge budget. These tests pin the guardrail that turns the next such
// regression into a refusal at mint time: the default, the precedence, the
// refusal text, and the two places it must NOT apply (verify, companions).

func TestMaxAttestationBytesDefaultIs4MiBOnRunAndSign(t *testing.T) {
	for _, cmd := range []struct {
		name string
		flag string
	}{{"run", RunCmd().Flags().Lookup(options.MaxAttestationBytesFlag).DefValue}, {"sign", SignCmd().Flags().Lookup(options.MaxAttestationBytesFlag).DefValue}} {
		require.Equal(t, "4MiB", cmd.flag, "%s default", cmd.name)
	}
	require.Equal(t, 4<<20, options.DefaultMaxAttestationBytes)
	// verify reads evidence, it does not mint it: old oversized envelopes must
	// stay verifiable, so it has no such flag at all.
	require.Nil(t, VerifyCmd().Flags().Lookup(options.MaxAttestationBytesFlag), "verify must not grow a size limit")
}

// The production failure, reduced: a collection over the limit is refused
// after the wrapped command ran and BEFORE anything is signed, written or
// uploaded. The same run under the default signs and writes.
func TestRunRefusesAnOversizedCollectionBeforeWritingIt(t *testing.T) {
	inventoryProfile(t, "compact", "131072")
	ro, _, key := inventoryRunFixture(t)
	marker := filepath.Join(ro.WorkingDir, "executed")
	out := filepath.Join(t.TempDir(), "run.json")

	cmd := RunCmd()
	cmd.SetArgs([]string{"--offline", "--step", "probe", "-a", "material,product", "-k", key, "--workingdir", ro.WorkingDir,
		"--capture-mode", "walk", "--max-attestation-bytes", "256", "-o", out, "--", "touch", marker})
	err := cmd.ExecuteContext(t.Context())
	require.Error(t, err)
	require.Contains(t, err.Error(), "attestation too large")
	require.Contains(t, err.Error(), "256", "the refusal names the limit")
	require.Contains(t, err.Error(), "--"+options.MaxAttestationBytesFlag)
	require.Contains(t, err.Error(), options.MaxAttestationBytesEnv)
	require.Contains(t, err.Error(), "material/v0.3", "the breakdown names the attestors by short name")
	require.FileExists(t, marker, "the size is only known after the command ran")
	require.NoFileExists(t, out, "an oversized statement must never reach disk")

	// Env is honoured when the flag is absent.
	t.Setenv(options.MaxAttestationBytesEnv, "256")
	cmd = RunCmd()
	cmd.SetArgs([]string{"--offline", "--step", "probe", "-a", "material,product", "-k", key, "--workingdir", ro.WorkingDir,
		"--capture-mode", "walk", "-o", out, "--", "true"})
	err = cmd.ExecuteContext(t.Context())
	require.ErrorContains(t, err, "attestation too large")
	require.NoFileExists(t, out)

	// The flag wins over env; 0 opts out with one warning line and signs.
	var stderr string
	_, stderr, err = inventoryCapture(t, func() error {
		cmd := RunCmd()
		cmd.SetArgs([]string{"--offline", "--step", "probe", "-a", "material,product", "-k", key, "--workingdir", ro.WorkingDir,
			"--capture-mode", "walk", "--max-attestation-bytes", "0", "-o", out, "--", "true"})
		return cmd.ExecuteContext(t.Context())
	})
	require.NoError(t, err)
	require.FileExists(t, out)
	require.Contains(t, stderr, "warning: --max-attestation-bytes=0: no attestation size limit")
	require.Equal(t, 1, strings.Count(stderr, "no attestation size limit"), "exactly one warning line")
}

func TestRunSignsUnderTheDefaultLimit(t *testing.T) {
	inventoryProfile(t, "compact", "131072")
	ro, _, key := inventoryRunFixture(t)
	out := filepath.Join(t.TempDir(), "run.json")
	cmd := RunCmd()
	cmd.SetArgs([]string{"--offline", "--step", "probe", "-a", "material,product", "-k", key, "--workingdir", ro.WorkingDir,
		"--capture-mode", "walk", "-o", out, "--", "true"})
	require.NoError(t, cmd.ExecuteContext(t.Context()))
	require.FileExists(t, out)
}

// msgLines splits a refusal into lines and returns an index helper, so the
// assertions read as "the remedy is the line under its attestor" rather than
// as substring soup over the whole message.
func msgLines(t *testing.T, msg string) ([]string, func(string) int) {
	t.Helper()
	lines := strings.Split(msg, "\n")
	return lines, func(sub string) int {
		for i, l := range lines {
			if strings.Contains(l, sub) {
				return i
			}
		}
		t.Fatalf("%q not in:\n%s", sub, msg)
		return -1
	}
}

func TestFormatStatementTooLargeNamesContributorsAndRemedies(t *testing.T) {
	// Every contributor here holds a real share of the statement, so every
	// one earns a remedy. The suppression rule for trivial contributors is
	// pinned separately, in TestFormatStatementTooLargeSuppressesRemediesForTrivialContributors.
	e := &workflow.StatementTooLargeError{
		PredicateType: attestation.CollectionType,
		Bytes:         49_380_120,
		Limit:         4 << 20,
		Contributors: []workflow.StatementContributor{
			{Type: commandrun.Type, Bytes: 25_000_000},
			{Type: product.Type, Bytes: 12_000_000},
			{Type: material.Type, Bytes: 7_000_000},
			{Type: "https://aflock.ai/attestations/git/v0.1", Bytes: 5_300_000},
		},
	}
	msg := formatStatementTooLarge(e).Error()

	require.True(t, strings.HasPrefix(msg, "attestation too large:"), msg)
	require.Contains(t, msg, "47.1 MiB", "human total")
	require.Contains(t, msg, "49,380,120 bytes", "exact total")
	require.Contains(t, msg, "4MiB limit", "the limit as the operator would write it")
	require.Contains(t, msg, "--"+options.MaxAttestationBytesFlag)
	require.Contains(t, msg, options.MaxAttestationBytesEnv)
	require.Contains(t, msg, "0.4 s/MB", "the reason for the limit")
	require.Contains(t, msg, "25 s", "the budget it protects")
	require.Contains(t, msg, "about 20 s per push", "49.4 MB x 0.4 s/MB, the cost this refusal prevents")

	// Largest first, short names, one remedy each.
	lines, idx := msgLines(t, msg)
	require.Less(t, idx("command-run/v0.2"), idx("product/v0.3"))
	require.Less(t, idx("product/v0.3"), idx("material/v0.3"))
	require.Less(t, idx("material/v0.3"), idx("git/v0.1"))

	require.Contains(t, lines[idx("command-run/v0.2")+1], "stdout", "command-run remedy: the stream")
	require.Contains(t, lines[idx("command-run/v0.2")+1], "redirect", "command-run remedy: redirect it to a product file")
	require.Contains(t, lines[idx("product/v0.3")+1], "--attestor-product-exclude-glob")
	require.Contains(t, lines[idx("material/v0.3")+1], "--material-manifest")
	require.Contains(t, lines[idx("material/v0.3")+1], "no include/exclude glob", "material remedy states the fact size_advice.go states")
	require.Contains(t, lines[idx("git/v0.1")+1], "-a", "generic remedy: drop it from the attestor list")
	require.Contains(t, lines[idx("git/v0.1")+1], "--"+options.MaxAttestationBytesFlag)
}

// A remedy is an instruction, and an instruction that cannot help is worse
// than silence: an operator told to narrow their product globs will try it
// before re-reading the 144-byte figure on the line above. Sizes are always
// printed — that is the measurement — but a remedy is printed only for the
// largest contributor and for anything holding a real share of the statement.
func TestFormatStatementTooLargeSuppressesRemediesForTrivialContributors(t *testing.T) {
	e := &workflow.StatementTooLargeError{
		PredicateType: attestation.CollectionType,
		Bytes:         284_042,
		Limit:         8 << 10,
		Contributors: []workflow.StatementContributor{
			{Type: commandrun.Type, Bytes: 267_000}, // 94%
			{Type: "https://aflock.ai/attestations/git/v0.1", Bytes: 8_500},
			{Type: material.Type, Bytes: 334},
			{Type: product.Type, Bytes: 144},
		},
	}
	msg := formatStatementTooLarge(e).Error()
	lines, idx := msgLines(t, msg)

	// Every contributor's size is still reported.
	require.Contains(t, msg, "260.7 KiB")
	require.Contains(t, msg, "334 B")
	require.Contains(t, msg, "144 B")

	// The dominant one carries its remedy...
	require.Contains(t, lines[idx("command-run/v0.2")+1], "redirect")
	// ...and the three that cannot move the number do not.
	require.NotContains(t, msg, "--attestor-product-exclude-glob",
		"a 144-byte product predicate must not be handed a product-glob remedy")
	require.NotContains(t, msg, "--material-manifest",
		"a 334-byte material predicate must not be handed a manifest remedy")
	require.NotContains(t, msg, "drop the attestor from -a",
		"an 8.5 KB git predicate must not be handed the generic remedy")

	// Counted, not inferred: header + "largest contributors:" + four
	// contributor lines + exactly one remedy + the impact line. A rule that
	// silently stopped printing the dominant remedy too would pass every
	// NotContains above.
	require.Len(t, lines, 8, "one remedy among four contributors:\n%s", msg)
	require.Equal(t, idx("command-run/v0.2")+1, idx("redirect"), "the remedy sits under its attestor")

	// The per-push cost clause is dropped rather than rounded to "about 0 s":
	// 284 KB is 0.11 s, and printing "0 s" argues against the limit.
	require.NotContains(t, msg, "0 s per push")
	require.NotContains(t, msg, "per push", "no cost clause below one second")
}

// Every flag a remedy names must be one `cilock run` accepts, or the message
// costs a gate cycle before the operator learns it was never valid (#9230).
func TestStatementTooLargeRemediesNameRealRunFlags(t *testing.T) {
	flags := RunCmd().Flags()
	flagRe := regexp.MustCompile(`--[a-z][a-z0-9-]*`)
	for _, typeURI := range []string{commandrun.Type, product.Type, material.Type, "https://aflock.ai/attestations/git/v0.1", ""} {
		for _, name := range flagRe.FindAllString(remedyFor(typeURI), -1) {
			require.NotNil(t, flags.Lookup(strings.TrimPrefix(name, "--")), "remedy for %q names %s, which cilock run does not accept", typeURI, name)
		}
	}
}

// `cilock sign` refuses a file over the limit before it looks for a signer
// or opens the output, and an already-signed statement handed to it is
// explained with the same breakdown `cilock run` gives.
func TestSignRefusesAnOversizedFile(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "signed.json")
	so := options.SignOptions{OutFilePath: out, DataType: "https://witness.testifysec.com/policy/v0.1", MaxAttestationBytes: 64}

	err := signBytes(context.Background(), so, bytes.Repeat([]byte("p"), 65), &fakeSignerForTesting{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "attestation too large")
	require.NotContains(t, err.Error(), "fake signer", "the size check runs before the signer is touched")
	require.NoFileExists(t, out, "a refused input must not create or truncate the output")

	// At the limit the check passes and the (fake) signer is reached.
	err = signBytes(context.Background(), so, bytes.Repeat([]byte("p"), 64), &fakeSignerForTesting{})
	require.ErrorContains(t, err, "fake signer")

	// Zero is unlimited, matching run and the direct runSign callers that
	// never set the field.
	so.MaxAttestationBytes = 0
	err = signBytes(context.Background(), so, bytes.Repeat([]byte("p"), 1<<20), &fakeSignerForTesting{})
	require.ErrorContains(t, err, "fake signer")
}

func TestSignRefusalBreaksDownACollectionStatement(t *testing.T) {
	stmt := oversizedCollectionStatement(t, 1<<16)
	so := options.SignOptions{OutFilePath: filepath.Join(t.TempDir(), "signed.json"), DataType: intoto.PayloadType, MaxAttestationBytes: 4096}
	err := signBytes(context.Background(), so, stmt, &fakeSignerForTesting{})
	require.Error(t, err)
	msg := err.Error()
	require.Contains(t, msg, "attestation too large")
	require.Contains(t, msg, "command-run/v0.2", "the largest attestor is named")
	require.Contains(t, msg, "stdout", "with its remedy")
	require.Contains(t, msg, "4KiB limit")

	// The same bytes through the cobra command, so the flag is wired.
	in := filepath.Join(t.TempDir(), "stmt.json")
	require.NoError(t, os.WriteFile(in, stmt, 0o600))
	cmd := SignCmd()
	cmd.SetArgs([]string{"-f", in, "-o", so.OutFilePath, "--platform-url", "", "--max-attestation-bytes", "4KiB"})
	err = cmd.Execute()
	require.ErrorContains(t, err, "attestation too large")
	require.NoFileExists(t, so.OutFilePath)
}

// Verification of old evidence must keep working whatever the mint-time
// limit is: an envelope far over 4 MiB loads and verifies.
func TestVerifyStillReadsAnOversizedEnvelope(t *testing.T) {
	stmt := oversizedCollectionStatement(t, 5<<20)
	require.Greater(t, len(stmt), options.DefaultMaxAttestationBytes)
	_, signer, _ := inventoryRunFixture(t)
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(stmt), dsse.SignWithSigners(signer))
	require.NoError(t, err)
	raw, err := json.Marshal(env)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "old.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))

	loaded, err := loadEnvelopeFromFile(path)
	require.NoError(t, err, "verify's loader must not refuse by size")
	require.Equal(t, len(stmt), len(loaded.Payload))
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	checked, err := loaded.Verify(dsse.VerifyWithVerifiers(verifier))
	require.NoError(t, err)
	require.Len(t, checked, 1)

	// And the best-effort loader used for --attestations files.
	envs, err := loadEnvelopesBestEffort(path)
	require.NoError(t, err)
	require.Len(t, envs, 1)
}

// oversizedCollectionStatement builds a collection statement whose
// command-run entry carries about n bytes of stdout: the shape of the
// production envelopes this limit exists for.
func oversizedCollectionStatement(t *testing.T, n int) []byte {
	t.Helper()
	type entry struct {
		Type        string          `json:"type"`
		Attestation json.RawMessage `json:"attestation"`
	}
	stdout, err := json.Marshal(map[string]any{"cmd": []string{"go", "test", "-json", "./..."}, "stdout": strings.Repeat(`{"Action":"output"}`+"\n", n/20), "exitcode": 0})
	require.NoError(t, err)
	git, err := json.Marshal(map[string]string{"commithash": strings.Repeat("a", 40)})
	require.NoError(t, err)
	predicate, err := json.Marshal(map[string]any{"name": "push-tests", "attestations": []entry{
		{Type: "https://aflock.ai/attestations/git/v0.1", Attestation: git},
		{Type: commandrun.Type, Attestation: stdout},
	}})
	require.NoError(t, err)
	stmt, err := json.Marshal(map[string]any{
		"_type":         intoto.StatementType,
		"predicateType": attestation.CollectionType,
		"subject":       []any{},
		"predicate":     json.RawMessage(predicate),
	})
	require.NoError(t, err)
	return stmt
}

// The command-run remedy depends on what filled it. Redirecting stdout is
// right when stdout is the bulk and useless when the bulk is the process tree
// (a 17 MiB busybox build had 21 KB of stdout and 5,865 process records).
func TestFormatStatementTooLargeNamesTheProcessTreeWhenThatIsTheBulk(t *testing.T) {
	e := &workflow.StatementTooLargeError{
		PredicateType: attestation.CollectionType,
		Bytes:         18_050_318,
		Limit:         4 << 20,
		Contributors: []workflow.StatementContributor{{
			Type:  commandrun.Type,
			Bytes: 18_049_000,
			Fields: []workflow.StatementField{
				{Name: "processes", Bytes: 13_990_014, Count: 5865},
				{Name: "cmdlines", Bytes: 3_412_666, Count: -1},
				{Name: "stdout", Bytes: 21_369, Count: -1},
			},
		}},
	}
	msg := formatStatementTooLarge(e).Error()

	require.Contains(t, msg, "process tree")
	require.Contains(t, msg, "13.3 MiB", "the field's size")
	require.Contains(t, msg, "5,865 processes", "how many records it holds")
	require.NotContains(t, msg, "redirect the noisy stream", "stdout is 21 KB; redirecting it cannot help")
	require.Contains(t, msg, "--"+options.MaxAttestationBytesFlag)
}

func TestFormatStatementTooLargeStillSaysRedirectWhenStdoutIsTheBulk(t *testing.T) {
	e := &workflow.StatementTooLargeError{
		PredicateType: attestation.CollectionType,
		Bytes:         9_000_000,
		Limit:         4 << 20,
		Contributors: []workflow.StatementContributor{{
			Type:  commandrun.Type,
			Bytes: 9_000_000,
			Fields: []workflow.StatementField{
				{Name: "stdout", Bytes: 8_900_000, Count: -1},
				{Name: "processes", Bytes: 60_000, Count: 12},
			},
		}},
	}
	msg := formatStatementTooLarge(e).Error()
	require.Contains(t, msg, "redirect the noisy stream")
	require.NotContains(t, msg, "process tree")
}

// A statement still over the limit after its attestors moved their bulk into
// companions says so, so the operator reads the breakdown as what REMAINED and
// does not chase the trace that already moved.
func TestFormatStatementTooLargeSaysWhatAlreadyMoved(t *testing.T) {
	msg := formatStatementTooLarge(&workflow.StatementTooLargeError{
		PredicateType: attestation.CollectionType,
		Bytes:         5 << 20,
		Limit:         4 << 20,
		Detached:      []string{"command-run process trace", "product leaves"},
		Contributors:  []workflow.StatementContributor{{Type: commandrun.SkeletonType, Bytes: 5 << 20}},
	}).Error()
	require.Contains(t, msg, "already moved into signed companions: command-run process trace, product leaves")
	require.Less(t, strings.Index(msg, "already moved"), strings.Index(msg, "largest contributors"))
}

// CD run 43935640754 (2026-11-16) was refused at 4.5 MiB with command-run's
// "summary" at 4.4 MiB and nothing more specific, so nobody could tell which
// summary member grew. The refusal now lists every nested member over 64 KiB
// by path, largest first. The list name is one cilock has never heard of: the
// breakdown is read off the JSON, never off a table of known field names.
func TestRefusalNamesTheOversizedSummaryMember(t *testing.T) {
	list := make([]string, 4000)
	for i := range list {
		list[i] = fmt.Sprintf("/nix/store/%040d/lib/libfoo.so", i)
	}
	listJSON, err := json.Marshal(list)
	require.NoError(t, err)
	require.Greater(t, len(listJSON), 128<<10)
	cr, err := json.Marshal(map[string]any{
		"cmd": []string{"go", "build", "./..."},
		"summary": map[string]any{
			"processCount": 12,
			"diagnostics":  map[string]any{"unboundedThing": json.RawMessage(listJSON), "smallThing": []int{1, 2, 3}},
		},
	})
	require.NoError(t, err)
	predicate, err := json.Marshal(map[string]any{"name": "build", "attestations": []map[string]any{
		{"type": commandrun.Type, "attestation": json.RawMessage(cr)},
	}})
	require.NoError(t, err)
	stmt, err := json.Marshal(map[string]any{"_type": intoto.StatementType, "predicateType": attestation.CollectionType,
		"subject": []any{}, "predicate": json.RawMessage(predicate)})
	require.NoError(t, err)

	so := options.SignOptions{OutFilePath: filepath.Join(t.TempDir(), "signed.json"), DataType: intoto.PayloadType, MaxAttestationBytes: 64 << 10}
	err = signBytes(context.Background(), so, stmt, &fakeSignerForTesting{})
	require.Error(t, err)
	require.Equal(t, exitDataErr, exitCodeFor(err))
	msg := err.Error()
	lines, line := msgLines(t, msg)
	member := line("summary.diagnostics.unboundedThing")
	require.Contains(t, lines[member], humanByteCount(len(listJSON)), "the member is named with its size")
	require.Contains(t, lines[member], "4,000 entries")
	parent := -1
	for i, l := range lines {
		if strings.HasSuffix(l, " summary.diagnostics") {
			parent = i
		}
	}
	require.NotEqual(t, -1, parent, "summary.diagnostics itself is over 64 KiB and listed:\n%s", msg)
	require.Less(t, parent, member, "largest first: the parent outranks the list inside it")
	require.NotContains(t, msg, "smallThing", "members under 64 KiB are not listed")
	require.NotContains(t, msg, "processCount")
}

// A refused run writes the statement it would have signed to
// <outfile>.refused so the oversized field can be read, and names that path.
// The statement is unsigned, the outfile itself is never written, nothing is
// uploaded, and the exit code stays EX_DATAERR.
func TestRunWritesTheRefusedStatementUnsignedAndUploadsNothing(t *testing.T) {
	inventoryProfile(t, "compact", "131072")
	ro, _, key := inventoryRunFixture(t)
	var uploads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		uploads.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	out := filepath.Join(t.TempDir(), "run.json")

	cmd := RunCmd()
	cmd.SetArgs([]string{"--platform-url", "", "--enable-archivista", "--archivista-server", srv.URL, "--step", "probe",
		"-a", "material,product", "-k", key, "--workingdir", ro.WorkingDir, "--capture-mode", "walk",
		"--max-attestation-bytes", "256", "-o", out, "--", "true"})
	err := cmd.ExecuteContext(t.Context())
	srv.Close()
	require.ErrorContains(t, err, "attestation too large")
	require.Equal(t, exitDataErr, exitCodeFor(err))
	require.Contains(t, err.Error(), out+".refused", "the message names where the refused statement went")
	require.NoFileExists(t, out, "the refused statement is never written as the attestation")
	require.Zero(t, uploads.Load(), "nothing is uploaded")

	raw, err := os.ReadFile(out + ".refused")
	require.NoError(t, err)
	var stmt map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &stmt))
	require.Contains(t, stmt, "predicate", "it holds the in-toto statement itself")
	require.JSONEq(t, `"`+attestation.CollectionType+`"`, string(stmt["predicateType"]))
	require.NotContains(t, stmt, "signatures", "it is not a DSSE envelope: nothing was signed")
	require.NotContains(t, stmt, "payloadType")
	require.Greater(t, len(raw), 256, "it is the statement that was over the limit")
}

// The .refused path is predictable, so whatever already sits there must not
// steer the write: a symlink planted at it (here aimed at the evidence
// outfile) is replaced, never followed, and a pre-existing world-readable
// file is replaced by a fresh 0600 one rather than overwritten in place with
// its old permissions.
func TestRefusedStatementDoesNotFollowOrInheritWhatIsAlreadyThere(t *testing.T) {
	stmt := []byte(`{"predicateType":"x","predicate":{}}`)
	e := &workflow.StatementTooLargeError{PredicateType: "x", Bytes: len(stmt), Limit: 1, Statement: stmt}

	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "run.json")
		require.NoError(t, os.WriteFile(out, []byte("evidence"), 0o644))
		require.NoError(t, os.Symlink(out, out+".refused"))

		err := refuseOversizedRun(e, out)
		require.Contains(t, err.Error(), "is at "+out+".refused")

		got, rerr := os.ReadFile(out)
		require.NoError(t, rerr)
		require.Equal(t, "evidence", string(got), "the symlink's target is untouched")
		fi, lerr := os.Lstat(out + ".refused")
		require.NoError(t, lerr)
		require.True(t, fi.Mode().IsRegular(), "the symlink was replaced by a regular file")
		require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
		got, rerr = os.ReadFile(out + ".refused")
		require.NoError(t, rerr)
		require.Equal(t, stmt, got)
	})

	t.Run("existing file keeps no permissions", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "run.json")
		require.NoError(t, os.WriteFile(out+".refused", []byte("old"), 0o644))
		require.NoError(t, os.Chmod(out+".refused", 0o644))

		refuseOversizedRun(e, out) //nolint:errcheck // the file is what is under test
		fi, lerr := os.Lstat(out + ".refused")
		require.NoError(t, lerr)
		require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
		got, rerr := os.ReadFile(out + ".refused")
		require.NoError(t, rerr)
		require.Equal(t, stmt, got)
		entries, derr := os.ReadDir(dir)
		require.NoError(t, derr)
		require.Len(t, entries, 1, "no temporary file is left behind")
	})
}

// An evidence outfile that is a symlink is never written beside: a link can
// reach <outfile>.refused by routes no path comparison sees (through a
// directory alias, for one), and then the sidecar would either overwrite the
// file backing the evidence or be read as the evidence. Whatever the link
// points at is left exactly as it was, and the message says why.
func TestRefusedStatementIsNotWrittenBesideASymlinkedOutfile(t *testing.T) {
	stmt := []byte(`{"predicateType":"x","predicate":{}}`)
	e := &workflow.StatementTooLargeError{PredicateType: "x", Bytes: len(stmt), Limit: 1, Statement: stmt}
	for name, link := range map[string]func(dir, out string){
		"dangling to the sidecar": func(_, out string) {
			require.NoError(t, os.Symlink(filepath.Base(out)+".refused", out))
		},
		"chain to the sidecar": func(dir, out string) {
			require.NoError(t, os.Symlink(out+".refused", filepath.Join(dir, "hop")))
			require.NoError(t, os.Symlink("hop", out))
		},
		"through a directory alias onto existing evidence": func(dir, out string) {
			require.NoError(t, os.WriteFile(out+".refused", []byte("evidence"), 0o644))
			require.NoError(t, os.Symlink(".", filepath.Join(dir, "alias")))
			require.NoError(t, os.Symlink(filepath.Join("alias", filepath.Base(out)+".refused"), out))
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "run.json")
			link(dir, out)
			before, _ := os.ReadFile(out + ".refused")

			err := refuseOversizedRun(e, out)
			require.Equal(t, exitDataErr, exitCodeFor(err))
			require.Contains(t, err.Error(), "not writing the refused statement")
			require.Contains(t, err.Error(), out+" is a symlink")
			after, _ := os.ReadFile(out + ".refused")
			require.Equal(t, before, after, "whatever the outfile points at is untouched")
			fi, lerr := os.Lstat(out)
			require.NoError(t, lerr)
			require.NotZero(t, fi.Mode()&os.ModeSymlink, "the outfile link itself is untouched")
		})
	}
}

// Member and field names are decoded from the statement, which `cilock sign`
// takes from a file: a key holding a terminal escape or a newline must not
// reach the operator's terminal raw or forge a line of the report.
func TestFormatStatementTooLargeEscapesControlCharactersInNames(t *testing.T) {
	e := &workflow.StatementTooLargeError{
		PredicateType: attestation.CollectionType, Bytes: 10 << 20, Limit: 1 << 20,
		Contributors: []workflow.StatementContributor{{
			Type: commandrun.Type, Bytes: 9 << 20,
			Fields: []workflow.StatementField{
				{Name: "processes", Bytes: 5 << 20, Count: -1},
				{Name: "evil\x1b[2Jfield", Bytes: 4 << 20, Count: -1},
			},
			Members: []workflow.StatementField{{Name: "summary.bad\nline\x1b]0;x\x07.ok", Bytes: 200 << 10, Count: -1}},
		}},
	}
	msg := formatStatementTooLarge(e).Error()
	require.NotContains(t, msg, "\x1b")
	require.NotContains(t, msg, "\x07")
	require.NotContains(t, msg, "bad\nline")
	require.Contains(t, msg, `"summary.bad\nline\x1b]0;x\a.ok"`,
		"a name not built by the walker (which quotes per component) is quoted whole")
	require.Contains(t, msg, `"evil\x1b[2Jfield"`)
}

// The contributor's predicate type is read from the same file as the names.
func TestFormatStatementTooLargeEscapesControlCharactersInTypes(t *testing.T) {
	e := &workflow.StatementTooLargeError{
		PredicateType: "https://x/a\x1b[31m/v1", Bytes: 2 << 20, Limit: 1 << 20,
		Contributors: []workflow.StatementContributor{{Type: "https://x/b\nforged/v1", Bytes: 1 << 20}},
	}
	msg := formatStatementTooLarge(e).Error()
	require.NotContains(t, msg, "\x1b")
	require.NotContains(t, msg, "b\nforged")
	require.Contains(t, msg, `"a\x1b[31m/v1"`)
}
