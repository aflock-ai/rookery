// jade:ring local

// Copyright 2026 The Witness Contributors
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

package policysig

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/log"
)

const wildcardWarning = "policy signature verification is using all-wildcard certificate constraints; any certificate from a trusted CA will be accepted as a policy signer — use VerifyWithPolicyCertConstraints to restrict"

type warnRecorder struct {
	log.SilentLogger
	mu    sync.Mutex
	lines []string
}

func (w *warnRecorder) Warn(args ...interface{}) {
	w.mu.Lock()
	w.lines = append(w.lines, fmt.Sprint(args...))
	w.mu.Unlock()
}

func (w *warnRecorder) matching(sub string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for _, l := range w.lines {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return out
}

func recordWarnings(t *testing.T) *warnRecorder {
	t.Helper()
	prev := log.GetLogger()
	w := &warnRecorder{}
	log.SetLogger(w)
	log.ResetWarnEvery()
	t.Cleanup(func() { log.SetLogger(prev); log.ResetWarnEvery() })
	return w
}

// The all-wildcard warning fired on every policy verification (~36 lines an
// hour in prod). It is rate-limited, not removed: the first verification in a
// process still logs the full, unchanged text, and the condition it reports
// (any cert from a trusted CA is accepted as a policy signer) is unchanged.
func TestWildcardWarning_FirstVerifyLogsFullTextThenRateLimited(t *testing.T) {
	w := recordWarnings(t)
	for i := 0; i < 1000; i++ {
		_ = VerifyPolicySignature(context.Background(), dsse.Envelope{}, NewVerifyPolicySignatureOptions())
	}
	got := w.matching("all-wildcard certificate constraints")
	if len(got) != 1 {
		t.Fatalf("1000 all-wildcard verifications: want exactly 1 warning, got %d", len(got))
	}
	if got[0] != wildcardWarning {
		t.Fatalf("the first warning must keep its exact text\nwant %q\ngot  %q", wildcardWarning, got[0])
	}
}

func TestWildcardWarning_ConstrainedOptionsStillDoNotWarn(t *testing.T) {
	w := recordWarnings(t)
	vo := NewVerifyPolicySignatureOptions(VerifyWithPolicyCertConstraints("signer", []string{"*"}, []string{"*"}, []string{"*"}, []string{"*"}))
	_ = VerifyPolicySignature(context.Background(), dsse.Envelope{}, vo)
	if got := w.matching("all-wildcard"); len(got) != 0 {
		t.Fatalf("constrained options must not warn, got %q", got)
	}
}

// The advisory repeats hourly per process, not every 10 minutes
// (PRODLOG-19).
func TestWildcardWarning_RepeatsHourly(t *testing.T) {
	if wildcardWarnInterval != time.Hour {
		t.Fatalf("wildcardWarnInterval = %s, want 1h", wildcardWarnInterval)
	}
}
