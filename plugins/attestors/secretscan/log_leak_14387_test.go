// jade:ring local

// Copyright 2025 The Witness Contributors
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
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/stretchr/testify/require"
)

// recordingLogger keeps every line logged at every level, debug included.
type recordingLogger struct {
	mu    sync.Mutex
	lines []string
}

func (l *recordingLogger) add(s string) {
	l.mu.Lock()
	l.lines = append(l.lines, s)
	l.mu.Unlock()
}

func (l *recordingLogger) Errorf(f string, a ...interface{}) { l.add(fmt.Sprintf(f, a...)) }
func (l *recordingLogger) Error(a ...interface{})            { l.add(fmt.Sprint(a...)) }
func (l *recordingLogger) Warnf(f string, a ...interface{})  { l.add(fmt.Sprintf(f, a...)) }
func (l *recordingLogger) Warn(a ...interface{})             { l.add(fmt.Sprint(a...)) }
func (l *recordingLogger) Debugf(f string, a ...interface{}) { l.add(fmt.Sprintf(f, a...)) }
func (l *recordingLogger) Debug(a ...interface{})            { l.add(fmt.Sprint(a...)) }
func (l *recordingLogger) Infof(f string, a ...interface{})  { l.add(fmt.Sprintf(f, a...)) }
func (l *recordingLogger) Info(a ...interface{})             { l.add(fmt.Sprint(a...)) }

// TestDebugLogNeverCarriesSecret_14387: with logging at debug level, a scan
// that finds a secret must not print it. CI logs are kept and widely readable,
// so a secret printed there is published. The plaintext secret used to ride in
// the dedupe key that findings.go logs when the same secret turns up twice in
// one file, which this test provokes on purpose (two copies plus a base64
// copy, so the decoded layer finds it again too).
func TestDebugLogNeverCarriesSecret_14387(t *testing.T) {
	// Built at run time so no credential-shaped literal is committed.
	r := rand.New(rand.NewSource(1438714387)) //nolint:gosec // deterministic fixture
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	body := make([]byte, 36)
	for i := range body {
		body[i] = alnum[r.Intn(len(alnum))]
	}
	secret := "gh" + "p_" + string(body)

	dir := t.TempDir()
	content := "token: " + secret + "\nagain: " + secret + "\nencoded: " +
		base64.StdEncoding.EncodeToString([]byte(secret)) + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "planted.txt"), []byte(content), 0o600))

	rec := &recordingLogger{}
	prev := log.GetLogger()
	log.SetLogger(rec)
	t.Cleanup(func() { log.SetLogger(prev) })

	scan := New()
	ctx, err := attestation.NewContext("log-leak-14387",
		[]attestation.Attestor{product.New(), scan},
		attestation.WithWorkingDir(dir),
	)
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())

	found := false
	for _, f := range scan.Findings {
		if strings.HasPrefix(f.RuleID, "github") {
			found = true
		}
	}
	require.True(t, found, "precondition: the planted PAT was not found, so the log assertion would pass vacuously")

	rec.mu.Lock()
	defer rec.mu.Unlock()
	require.NotEmpty(t, rec.lines, "precondition: nothing was logged at debug level")
	for _, line := range rec.lines {
		for i := 0; i+8 <= len(body); i++ {
			if w := string(body[i : i+8]); strings.Contains(line, w) {
				t.Fatalf("a log line carries part of the secret (%q): %s", w, line)
			}
		}
	}
}
