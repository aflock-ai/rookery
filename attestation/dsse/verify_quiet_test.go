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

package dsse

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// levelRecorder is a log.Logger that keeps every line with its level, so a
// test can tell a debug line from an info, warn or error one.
type levelRecorder struct {
	mu    sync.Mutex
	lines []string
}

func (r *levelRecorder) add(level, s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, level+" "+s)
}

func (r *levelRecorder) Errorf(f string, a ...interface{}) { r.add("ERROR", fmt.Sprintf(f, a...)) }
func (r *levelRecorder) Error(a ...interface{})            { r.add("ERROR", fmt.Sprint(a...)) }
func (r *levelRecorder) Warnf(f string, a ...interface{})  { r.add("WARN", fmt.Sprintf(f, a...)) }
func (r *levelRecorder) Warn(a ...interface{})             { r.add("WARN", fmt.Sprint(a...)) }
func (r *levelRecorder) Debugf(f string, a ...interface{}) { r.add("DEBUG", fmt.Sprintf(f, a...)) }
func (r *levelRecorder) Debug(a ...interface{})            { r.add("DEBUG", fmt.Sprint(a...)) }
func (r *levelRecorder) Infof(f string, a ...interface{})  { r.add("INFO", fmt.Sprintf(f, a...)) }
func (r *levelRecorder) Info(a ...interface{})             { r.add("INFO", fmt.Sprint(a...)) }

// captureStderr runs fn with os.Stderr redirected and returns what it wrote.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stderr
	r, w, err := os.Pipe()
	require.NoError(t, err)
	os.Stderr = w
	done := make(chan []byte)
	go func() {
		b, _ := io.ReadAll(r)
		done <- b
	}()
	defer func() { os.Stderr = orig }()
	fn()
	require.NoError(t, w.Close())
	return string(<-done)
}

// TestVerify_SignerIdentityOnlyAtDebug is the regression for #12647: Verify
// wrote every candidate's certificate subject and issuer to stderr whatever
// the caller's verbosity, so judge-api pushed signer identities (email SANs
// among them) into its logs for up to 1,000 candidates per evaluation. The
// lines belong to the library logger at debug level, where a caller that
// asked for verbose output still sees them. Both certificate branches are
// covered: with a timestamp verifier and without one.
func TestVerify_SignerIdentityOnlyAtDebug(t *testing.T) {
	now := time.Now()
	root, leaf, leafPriv := failClosedCertChain(t, now.Add(-1*time.Hour), 24*time.Hour)
	ft := timestamp.FakeTimestamper{T: now}
	s, err := cryptoutil.NewSigner(leafPriv, cryptoutil.SignWithCertificate(leaf))
	require.NoError(t, err)
	env, err := Sign("test", bytes.NewReader([]byte("quiet-payload")), SignWithSigners(s), SignWithTimestampers(ft))
	require.NoError(t, err)

	cases := map[string][]VerificationOption{
		"timestamped":  {VerifyWithRoots(root), VerifyWithTimestampVerifiers(ft)},
		"no-timestamp": {VerifyWithRoots(root)},
		"tsa-fails":    {VerifyWithRoots(root), VerifyWithTimestampVerifiers(timestamp.FakeTimestamper{T: now.Add(time.Hour)})},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			rec := &levelRecorder{}
			prev := log.GetLogger()
			log.SetLogger(rec)
			t.Cleanup(func() { log.SetLogger(prev) })

			stderr := captureStderr(t, func() { _, _ = env.Verify(opts...) })
			assert.NotContains(t, stderr, leaf.Subject.CommonName, "certificate subject reached stderr")
			assert.NotContains(t, stderr, "[dsse-verify]", "verify diagnostics reached stderr")

			sawSubject := false
			for _, l := range rec.lines {
				if strings.Contains(l, leaf.Subject.CommonName) {
					assert.True(t, strings.HasPrefix(l, "DEBUG "), "signer identity logged above debug: %q", l)
					sawSubject = true
				}
			}
			assert.True(t, sawSubject, "debug output must still name the certificate subject")
		})
	}
}
