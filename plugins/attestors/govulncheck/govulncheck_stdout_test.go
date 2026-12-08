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

package govulncheck

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failedCommandRun is a command-run whose Attest failed after it recorded the
// run, so the collection carries its data and its error.
type failedCommandRun struct{ tracedCommandRun }

func (f *failedCommandRun) Attest(_ *attestation.AttestationContext) error {
	return errors.New("command-run: signal: killed")
}

// trustedScanner and otherScanner are sha256 values of two govulncheck builds:
// the one the attestor is configured to trust, and one it is not.
var (
	trustedScanner = strings.Repeat("ab", 32)
	otherScanner   = strings.Repeat("cd", 32)
)

// program is the command-run's record of the binary argv[0] resolved to.
func program(sha string) *commandrun.ProgramRef {
	return &commandrun.ProgramRef{Path: "/home/ci/go/bin/govulncheck",
		Digest: cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: sha}}
}

// stdoutRun is one collection as `cilock run -- govulncheck -json ./...`
// builds it: govulncheck is the wrapped program, so its stream is the
// command-run's stdout and the working directory holds no file at all. The
// binary that ran is the trusted build.
func stdoutRun(t *testing.T, cmd []string, exit int, stdout []byte) (*Attestor, error) {
	t.Helper()
	return trustRun(t, New(WithTrustedScannerSHA256(trustedScanner)), program(trustedScanner), cmd, exit, stdout)
}

func trustRun(t *testing.T, gv *Attestor, prog *commandrun.ProgramRef, cmd []string, exit int, stdout []byte) (*Attestor, error) {
	t.Helper()
	execute := &tracedCommandRun{data: &commandrun.CommandRun{Cmd: cmd, ExitCode: exit, Stdout: string(stdout), Program: prog}}
	ctx, err := attestation.NewContext("test",
		[]attestation.Attestor{execute, product.New(), gv},
		attestation.WithWorkingDir(t.TempDir()))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	for _, c := range ctx.CompletedAttestors() {
		if c.Attestor.Name() == Name {
			return gv, c.Error
		}
	}
	t.Fatalf("govulncheck attestor did not run")
	return nil, nil
}

// TestAttest_ReadsTheStreamFromTheScannersOwnStdout pins the second source of
// a govulncheck stream (docs/design/planned/verified-scanner-run-closing.md §3).
// govulncheck has no output-file flag (x/vuln v1.9.0 internal/scan/flags.go),
// so a product file is always written by a redirect in some other process.
// When govulncheck itself is the wrapped program, cilock reads its stdout from
// the child's own pipe, and that is the stream: no other process wrote it.
func TestAttest_ReadsTheStreamFromTheScannersOwnStdout(t *testing.T) {
	clean := indentStream(t, cfgRecord("v1.9.0", "source"), sbomWithRoot, progFetching, osvRecord, progCheckSource)
	withFinding := indentStream(t, cfgRecord("v1.9.0", "source"), sbomWithRoot, progFetching, osvRecord, progCheckSource, pkgFinding)

	for _, tc := range []struct {
		name   string
		cmd    []string
		stream []byte
		total  int
	}{
		{"bare name, -json", []string{"govulncheck", "-json", "./..."}, clean, 0},
		{"absolute path, -C dir", []string{"/home/ci/go/bin/govulncheck", "-C", "subtrees/rookery/cilock", "-json", "./..."}, clean, 0},
		{"-format json", []string{"govulncheck", "-format", "json", "./..."}, withFinding, 1},
		{"-format=json", []string{"govulncheck", "-format=json", "./..."}, withFinding, 1},
		{"--json", []string{"govulncheck", "--json", "./..."}, clean, 0},
		{"-json=1", []string{"govulncheck", "-json=1", "./..."}, clean, 0},
		{"-mode source", []string{"govulncheck", "-mode", "source", "-json", "./..."}, clean, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gv, err := stdoutRun(t, tc.cmd, 0, tc.stream)
			require.NoError(t, err)
			assert.NotEmpty(t, gv.Report, "the stream on stdout is the signed report")
			assert.Empty(t, gv.ReportFile, "no file was read")
			assert.Equal(t, []string{"example.com/app"}, gv.Summary.ScanRoots)
			assert.Equal(t, tc.total, gv.Summary.TotalFindings)
			sum := sha256.Sum256(tc.stream)
			assert.Equal(t, hex.EncodeToString(sum[:]), gv.ReportDigestSet[cryptoutil.DigestValue{Hash: crypto.SHA256}],
				"the digest is of the stdout bytes")
		})
	}
}

// TestAttest_StdoutIsTheStreamOnlyWhenGovulncheckIsTheProgram pins who may
// speak through stdout: only govulncheck itself, in a JSON mode, exiting 0,
// with a stream that reached its checking record. A shell's stdout is
// whatever the script printed, so it is never read as a scan.
func TestAttest_StdoutIsTheStreamOnlyWhenGovulncheckIsTheProgram(t *testing.T) {
	clean := indentStream(t, cfgRecord("v1.9.0", "source"), sbomWithRoot, progFetching, osvRecord, progCheckSource)
	fetchOnly := indentStream(t, cfgRecord("v1.9.0", "source"), sbomWithRoot, progFetching)

	soft := []struct {
		name string
		cmd  []string
	}{
		{"a shell printed it", []string{"sh", "-c", "cat vulns.json"}},
		{"a shell ran govulncheck", []string{"bash", "-c", "govulncheck -json ./..."}},
		{"text mode", []string{"govulncheck", "./..."}},
		{"sarif", []string{"govulncheck", "-format", "sarif", "./..."}},
		{"a name that only ends in govulncheck", []string{"/usr/bin/not-govulncheck", "-json", "./..."}},
		{"-json=false", []string{"govulncheck", "-json=false", "./..."}},
		{"-json is -C's value", []string{"govulncheck", "-C", "-json", "./..."}},
		{"-json after the pattern", []string{"govulncheck", "./...", "-json"}},
		{"-format with no value", []string{"govulncheck", "-format"}},
		{"convert mode replays a report from stdin", []string{"govulncheck", "-mode=convert", "-format=json"}},
		{"convert mode, spaced", []string{"govulncheck", "-mode", "convert", "-json"}},
		{"extract mode", []string{"govulncheck", "-mode", "extract", "-json", "app"}},
		{"no argv", nil},
	}
	for _, tc := range soft {
		t.Run(tc.name, func(t *testing.T) {
			gv, err := stdoutRun(t, tc.cmd, 0, clean)
			require.Error(t, err)
			assert.True(t, attestation.IsSoftError(err), "nothing to attest is soft: %v", err)
			assert.Empty(t, gv.Report)
		})
	}

	t.Run("govulncheck exited non-zero", func(t *testing.T) {
		gv, err := stdoutRun(t, []string{"govulncheck", "-json", "./..."}, 1, clean)
		require.Error(t, err)
		assert.False(t, attestation.IsSoftError(err))
		assert.Contains(t, err.Error(), "exited with status 1")
		assert.Empty(t, gv.Report)
	})
	t.Run("govulncheck failed with its diagnostics on stderr only", func(t *testing.T) {
		gv, err := stdoutRun(t, []string{"govulncheck", "-json", "./..."}, 1, nil)
		require.Error(t, err)
		assert.False(t, attestation.IsSoftError(err), "a failed scan is not 'nothing to attest': %v", err)
		assert.Contains(t, err.Error(), "exited with status 1")
		assert.Empty(t, gv.Report)
	})
	t.Run("the stream stops before the checking record", func(t *testing.T) {
		gv, err := stdoutRun(t, []string{"govulncheck", "-json", "./..."}, 0, fetchOnly)
		require.Error(t, err)
		assert.False(t, attestation.IsSoftError(err))
		assert.Contains(t, err.Error(), "did not complete")
		assert.Empty(t, gv.Report)
	})
	t.Run("stdout is not a govulncheck stream", func(t *testing.T) {
		gv, err := stdoutRun(t, []string{"govulncheck", "-json", "./..."}, 0, []byte("govulncheck: loading packages: exit status 1\n"))
		require.Error(t, err)
		assert.True(t, attestation.IsSoftError(err))
		assert.Empty(t, gv.Report)
	})
}

// TestAttest_StdoutIsReadOnlyFromATrustedScannerBuild pins the binding of the
// stream to the binary: argv[0]'s name is whatever the caller typed, and a
// binary called govulncheck in the tree under test can print a clean report
// of code it never scanned. The command-run's program record carries the
// sha256 of the file argv[0] resolved to, and only a configured build counts.
func TestAttest_StdoutIsReadOnlyFromATrustedScannerBuild(t *testing.T) {
	clean := indentStream(t, cfgRecord("v1.9.0", "source"), sbomWithRoot, progFetching, osvRecord, progCheckSource)
	cmd := []string{"./bin/govulncheck", "-json", "./..."}

	t.Run("no trusted build configured", func(t *testing.T) {
		gv, err := trustRun(t, New(), program(trustedScanner), cmd, 0, clean)
		require.Error(t, err)
		assert.True(t, attestation.IsSoftError(err), "unconfigured is nothing to attest: %v", err)
		assert.Contains(t, err.Error(), "scanner-sha256")
		assert.Empty(t, gv.Report)
	})
	t.Run("another build ran", func(t *testing.T) {
		gv, err := trustRun(t, New(WithTrustedScannerSHA256(trustedScanner)), program(otherScanner), cmd, 0, clean)
		require.Error(t, err)
		assert.False(t, attestation.IsSoftError(err))
		assert.Contains(t, err.Error(), otherScanner)
		assert.Empty(t, gv.Report)
	})
	t.Run("no program record", func(t *testing.T) {
		gv, err := trustRun(t, New(WithTrustedScannerSHA256(trustedScanner)), nil, cmd, 0, clean)
		require.Error(t, err)
		assert.False(t, attestation.IsSoftError(err))
		assert.Contains(t, err.Error(), "no sha256")
		assert.Empty(t, gv.Report)
	})
	t.Run("a program record with no sha256", func(t *testing.T) {
		gv, err := trustRun(t, New(WithTrustedScannerSHA256(trustedScanner)), &commandrun.ProgramRef{Path: "/x/govulncheck"}, cmd, 0, clean)
		require.Error(t, err)
		assert.False(t, attestation.IsSoftError(err))
		assert.Empty(t, gv.Report)
	})
	// govulncheck has no output-file flag, so when it is the wrapped program a
	// report file beside it was written by something else: a binary from the
	// tree under test, named govulncheck, can write a clean one and print
	// nothing. The pin must not be skipped by putting the report in a file.
	t.Run("an untrusted build wrote a clean report file", func(t *testing.T) {
		tmp := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(tmp, "vulns.json"), clean, 0o644))
		gv := New(WithTrustedScannerSHA256(trustedScanner))
		execute := &tracedCommandRun{data: &commandrun.CommandRun{Cmd: cmd, Program: program(otherScanner)}}
		ctx, err := attestation.NewContext("test", []attestation.Attestor{execute, product.New(), gv}, attestation.WithWorkingDir(tmp))
		require.NoError(t, err)
		require.NoError(t, ctx.RunAttestors())
		var gerr error
		for _, c := range ctx.CompletedAttestors() {
			if c.Attestor.Name() == Name {
				gerr = c.Error
			}
		}
		require.Error(t, gerr)
		assert.Contains(t, gerr.Error(), otherScanner)
		assert.Empty(t, gv.Report)
		assert.Empty(t, gv.ReportFile)
	})
	t.Run("an unpinned govulncheck wrote a report file", func(t *testing.T) {
		tmp := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(tmp, "vulns.json"), clean, 0o644))
		gv := New()
		execute := &tracedCommandRun{data: &commandrun.CommandRun{Cmd: cmd, Program: program(trustedScanner)}}
		ctx, err := attestation.NewContext("test", []attestation.Attestor{execute, product.New(), gv}, attestation.WithWorkingDir(tmp))
		require.NoError(t, err)
		require.NoError(t, ctx.RunAttestors())
		var gerr error
		for _, c := range ctx.CompletedAttestors() {
			if c.Attestor.Name() == Name {
				gerr = c.Error
			}
		}
		require.Error(t, gerr)
		assert.True(t, attestation.IsSoftError(gerr), "%v", gerr)
		assert.Contains(t, gerr.Error(), "scanner-sha256")
		assert.Empty(t, gv.Report, "the file is not govulncheck's output, whoever wrote it")
	})
	t.Run("the command-run failed and a report file is present", func(t *testing.T) {
		tmp := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(tmp, "vulns.json"), clean, 0o644))
		gv := New(WithTrustedScannerSHA256(trustedScanner))
		execute := &failedCommandRun{tracedCommandRun{data: &commandrun.CommandRun{Cmd: cmd, Program: program(trustedScanner), Stdout: string(clean)}}}
		ctx, err := attestation.NewContext("test", []attestation.Attestor{execute, product.New(), gv}, attestation.WithWorkingDir(tmp))
		require.NoError(t, err)
		require.NoError(t, ctx.RunAttestors())
		var gerr error
		for _, c := range ctx.CompletedAttestors() {
			if c.Attestor.Name() == Name {
				gerr = c.Error
			}
		}
		require.Error(t, gerr)
		assert.False(t, attestation.IsSoftError(gerr))
		assert.Empty(t, gv.Report)
		assert.Empty(t, gv.ReportFile)
	})
	t.Run("the trusted build ran", func(t *testing.T) {
		gv, err := trustRun(t, New(WithTrustedScannerSHA256(otherScanner, trustedScanner)), program(trustedScanner), cmd, 0, clean)
		require.NoError(t, err)
		assert.NotEmpty(t, gv.Report)
	})
}

// TestScannerSHA256OptionTakesOnlyLowercaseHex: the program record writes a
// lowercase hex sha256, so any other spelling could never match and would
// silently trust nothing.
func TestScannerSHA256OptionTakesOnlyLowercaseHex(t *testing.T) {
	assert.True(t, validSHA256Hex(trustedScanner))
	for _, bad := range []string{"", strings.ToUpper(trustedScanner), trustedScanner[:63], trustedScanner + "0",
		"sha256:" + trustedScanner[7:], strings.Repeat("g", 64)} {
		assert.False(t, validSHA256Hex(bad), bad)
	}
}
