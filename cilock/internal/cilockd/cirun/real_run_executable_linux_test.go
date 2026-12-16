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

//go:build linux

package cirun_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/cli"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/cievidence"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/cirun"
	"github.com/stretchr/testify/require"
)

// This binary acts as cilock when the Runner starts it through realCilock's
// wrapper: the run command is cilock's own, and only the platform is
// replaced, by --offline and a test key, as in ci_attestor_options_test.go.
func init() {
	cirun.AsCilock = func(args []string) int {
		if len(args) == 0 || args[0] != "run" {
			fmt.Fprintln(os.Stderr, "the test cilock runs only `run`:", args)
			return 2
		}
		args = args[1:]
		if i := slices.Index(args, "--platform-url"); i >= 0 && i+1 < len(args) {
			args = slices.Delete(args, i, i+2)
		}
		cmd := cli.RunCmd()
		cmd.SetArgs(append([]string{"--offline", "--signer-file-key-path", os.Getenv(cirun.AsCilockEnv), "--capture-mode", "walk"}, args...))
		if err := cmd.ExecuteContext(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "cilock run:", err)
			return 1
		}
		return 0
	}
}

// realCilock writes an executable that runs this test binary as cilock with
// a fresh signing key and state directory, and returns its path.
func realCilock(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	dir := realDir(t)
	keyPath := filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	state := filepath.Join(dir, "state")
	require.NoError(t, os.Mkdir(state, 0o700))
	wrapper := filepath.Join(dir, "cilock")
	script := fmt.Sprintf("#!/bin/sh\n%s='%s' CILOCK_STATE_DIR='%s' exec '%s' \"$@\"\n", cirun.AsCilockEnv, keyPath, state, self)
	require.NoError(t, os.WriteFile(wrapper, []byte(script), 0o700)) // #nosec G306 -- a test executable
	return wrapper
}

func realDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	return d
}

// TestTheRecordNamesWhatTheRealCilockRunExecutes drives ci_run's Runner into
// a real `cilock run` and checks the executable ci_result records against
// the file that actually ran. Two files named tool sit on the run's PATH,
// each leaving its own mark when it executes. When the first one's
// interpreter is missing, execvp (and /usr/bin/env) would pass over it and
// run the second, but cilock run's own lookup need not: the record must say
// whichever file the run executed, or, when none ran, the one cilock run
// tried to execute (#25614).
func TestTheRecordNamesWhatTheRealCilockRunExecutes(t *testing.T) {
	cilock := realCilock(t)
	for _, tc := range []struct {
		name             string
		firstInterpreter func(t *testing.T) string
	}{
		{"the first candidate runs", func(*testing.T) string { return "/bin/sh" }},
		{"the first candidate's interpreter is missing", func(t *testing.T) string { return filepath.Join(realDir(t), "no-such-interpreter") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			marks := realDir(t)
			first, second := filepath.Join(realDir(t), "tool"), filepath.Join(realDir(t), "tool")
			for tool, interp := range map[string]string{first: tc.firstInterpreter(t), second: "/bin/sh"} {
				mark := filepath.Join(marks, strings.ReplaceAll(tool, "/", "_"))
				script := fmt.Sprintf("#!%s\necho ran > '%s'\n", interp, mark)
				require.NoError(t, os.WriteFile(tool, []byte(script), 0o755)) // #nosec G306 -- a test executable
			}
			r := &cirun.Runner{Cilock: cilock, Platform: "https://platform.invalid",
				Profile: map[string]string{"PATH": filepath.Dir(first) + ":" + filepath.Dir(second) + ":/usr/bin:/bin", "HOME": realDir(t)},
				Signer:  func() (string, error) { return "spiffe://test/agent", nil },
				Verify:  func([]byte, cievidence.Want) error { return fmt.Errorf("not checked here") }}
			job := cilockd.CIJob{RunID: "real", Workdir: ciCheckout(t), Commit: "0000000000000000000000000000000000000000",
				Request: cilockd.CIRequest{Argv: []string{"tool"}}}
			require.NoError(t, r.Start(context.Background(), job))
			var o cilockd.CIOutcome
			deadline := time.Now().Add(3 * time.Minute)
			for {
				out, done, err := r.Poll(context.Background(), job.RunID)
				require.NoError(t, err)
				if done {
					o = out
					break
				}
				require.True(t, time.Now().Before(deadline), "the run did not finish")
				time.Sleep(50 * time.Millisecond)
			}
			log := strings.Join(o.Log, "\n")

			var ran []string
			for _, tool := range []string{first, second} {
				if _, err := os.Stat(filepath.Join(marks, strings.ReplaceAll(tool, "/", "_"))); err == nil {
					ran = append(ran, tool)
				}
			}
			require.LessOrEqual(t, len(ran), 1, "both tools ran: %v\n%s", ran, log)
			require.NotNil(t, o.Executable, "ci_result records no executable\n%s", log)
			require.NotNil(t, o.Executable.Before, "ci_result records nothing before the run\n%s", log)
			recorded := o.Executable.Before.Path
			if len(ran) == 1 {
				require.Equal(t, ran[0], recorded, "ci_result records %s, but cilock run executed %s\n%s", recorded, ran[0], log)
				return
			}
			require.NotEqual(t, "the first candidate runs", tc.name, "the harness ran no command\n%s", log)
			// Nothing ran: the run's own lookup chose a file the kernel could
			// not execute, and its refusal names that file.
			require.Contains(t, log, "fork/exec "+recorded+":",
				"ci_result records %s, but cilock run tried to execute another file\n%s", recorded, log)
		})
	}
}
