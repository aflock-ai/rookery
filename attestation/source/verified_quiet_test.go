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

package source

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type debugRecorder struct {
	log.SilentLogger
	debug []string
}

func (r *debugRecorder) Debugf(f string, a ...interface{}) {
	r.debug = append(r.debug, strings.TrimSpace(fmt.Sprintf(f, a...)))
}

func (r *debugRecorder) Debug(a ...interface{}) {
	r.debug = append(r.debug, strings.TrimSpace(fmt.Sprint(a...)))
}

// TestVerifiedSearch_PerEnvelopeVerdictsOnlyAtDebug is the sibling of the
// dsse regression for #12647: the per-candidate verdict lines name each
// envelope and its signer's key id, and went to stderr for every candidate.
// They now go to the library logger at debug level. The one-line search
// summary carries counts, not identities, and stays on stderr.
func TestVerifiedSearch_PerEnvelopeVerdictsOnlyAtDebug(t *testing.T) {
	ok, okVerifier := signedCollectionForSubject(t, "ref-ok", "step1", "sha256", attestedDigest)
	bad, _ := signedCollectionForSubject(t, "ref-bad", "step1", "sha256", attestedDigest)
	kid, err := okVerifier.KeyID()
	require.NoError(t, err)

	cases := map[string]struct {
		env    CollectionEnvelope
		digest string
	}{
		"signature-ok":     {ok, attestedDigest},
		"signature-failed": {bad, attestedDigest},
		"subject-mismatch": {ok, requestedDigest},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			rec := &debugRecorder{}
			prev := log.GetLogger()
			log.SetLogger(rec)
			t.Cleanup(func() { log.SetLogger(prev) })

			vs := NewVerifiedSource(&lyingSourcer{env: c.env}, dsse.VerifyWithVerifiers(okVerifier))
			orig := os.Stderr
			r, w, perr := os.Pipe()
			require.NoError(t, perr)
			os.Stderr = w
			done := make(chan []byte)
			go func() { b, _ := io.ReadAll(r); done <- b }()
			_, serr := vs.Search(context.Background(), "step1", []string{c.digest}, nil)
			os.Stderr = orig
			require.NoError(t, w.Close())
			stderr := string(<-done)
			require.NoError(t, serr)

			assert.NotContains(t, stderr, "[verified-source] envelope", "per-envelope verdict reached stderr")
			assert.NotContains(t, stderr, truncLogField(kid), "signer key id reached stderr")
			assert.Contains(t, stderr, "[verified-source] search", "the search summary stays on stderr")
			assert.NotEmpty(t, rec.debug, "the verdict must still be visible at debug level")
		})
	}
}
