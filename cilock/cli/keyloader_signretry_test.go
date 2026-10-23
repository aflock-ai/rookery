// Copyright 2026 The Aflock Authors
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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// #15210: cd run 39912381163's attest-deploy got one HTTP 400 "There was an
// error processing the identity token" from Fulcio, cilock exited 1, and the
// deploy-helm record was never minted. Neighbouring runs on the same runner
// signed fine. The certificate is requested at signing time, after the wrapped
// command has finished, so it can be retried there without running the
// command again.

// recordFulcioBackoff records each backoff instead of sleeping it.
func recordFulcioBackoff(slept *[]time.Duration) signerLoadOption {
	return withFulcioRetrySleep(func(_ context.Context, d time.Duration) error {
		*slept = append(*slept, d)
		return nil
	})
}

func TestTransientFulcioRejectionIsRetriedWithoutRerunningTheCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	dir := t.TempDir()
	fulcio := newFakeFulcio(t, nil)
	fulcio.FailNext(1)
	token := unverifiedJWT(t, map[string]any{"email": "alice@acme.com", "exp": time.Now().Add(time.Hour).Unix()})

	refreshes := 0
	var slept []time.Duration
	signers, err := loadSigners(context.Background(), staticFulcioSignerOptions(fulcio.URL, &token),
		options.KMSSignerProviderOptions{}, onlyFulcio,
		withFulcioTokenRefresh(func() error { refreshes++; return nil }),
		recordFulcioBackoff(&slept))
	require.NoError(t, err)

	runs := filepath.Join(dir, "runs")
	outFile := filepath.Join(dir, "probe.json")
	ro := options.RunOptions{StepName: "probe", OutFilePath: outFile, NoDefaultAttestors: []string{"product"}}
	err = runRun(context.Background(), ro, []string{"sh", "-c", `echo ran >> "$0"`, runs}, nil, onlyFulcio, signers...)
	require.NoError(t, err, "one transient Fulcio rejection must not cost the record")

	ran, err := os.ReadFile(runs)
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(string(ran), "ran"), "the wrapped command must run exactly once")
	assert.Len(t, fulcio.Requests(), 2, "one rejected certificate request, then one that succeeded")
	assert.Equal(t, 2, refreshes, "each attempt must re-mint the identity token, not resend the rejected one")
	assert.Len(t, slept, 1, "one backoff between the two attempts")

	raw, err := os.ReadFile(outFile)
	require.NoError(t, err)
	var envelope struct {
		Signatures []struct {
			Sig         string `json:"sig"`
			Certificate string `json:"certificate"`
		} `json:"signatures"`
	}
	require.NoError(t, json.Unmarshal(raw, &envelope))
	require.Len(t, envelope.Signatures, 1)
	assert.NotEmpty(t, envelope.Signatures[0].Sig)
	assert.NotEmpty(t, envelope.Signatures[0].Certificate, "the record must be signed with the retried certificate")
}

func TestFulcioRejectionRetryIsBoundedToThreeAttempts(t *testing.T) {
	t.Parallel()
	fulcio := newFakeFulcio(t, nil)
	fulcio.FailNext(10)
	token := unverifiedJWT(t, map[string]any{"email": "alice@acme.com", "exp": time.Now().Add(time.Hour).Unix()})

	var slept []time.Duration
	signers, err := loadSigners(context.Background(), staticFulcioSignerOptions(fulcio.URL, &token),
		options.KMSSignerProviderOptions{}, onlyFulcio, recordFulcioBackoff(&slept))
	require.NoError(t, err)

	_, err = signers[0].Sign(bytes.NewBufferString("payload"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "error processing the identity token", "the last Fulcio answer must survive into the error")
	assert.Contains(t, err.Error(), "3 attempts")
	assert.Len(t, fulcio.Requests(), 3, "three attempts in total, then give up")
	require.Len(t, slept, 2)
	assert.Greater(t, slept[1], slept[0], "backoff must grow")

	_, err = signers[0].Sign(bytes.NewBufferString("again"))
	require.Error(t, err)
	assert.Len(t, fulcio.Requests(), 3, "a failed signer stays failed: the retry is bounded per run, not per signature")
}

// A refusal no fresh token can change is not retried: an expired static token
// (nobody re-mints it) never reaches Fulcio, once or three times.
func TestExpiredStaticTokenAtSigningIsNotRetried(t *testing.T) {
	t.Parallel()
	fulcio := newFakeFulcio(t, nil)
	start := time.Now()
	clock := start
	token := unverifiedJWT(t, map[string]any{"email": "alice@acme.com", "exp": start.Add(5 * time.Minute).Unix()})

	var slept []time.Duration
	signers, err := loadSigners(context.Background(), staticFulcioSignerOptions(fulcio.URL, &token),
		options.KMSSignerProviderOptions{}, onlyFulcio,
		withFulcioClock(func() time.Time { return clock }), recordFulcioBackoff(&slept))
	require.NoError(t, err)

	clock = start.Add(12 * time.Minute)
	_, err = signers[0].Sign(bytes.NewBufferString("payload"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be refreshed")
	assert.Empty(t, slept, "an expired static token is a terminal refusal, not a transient one")
	assert.Empty(t, fulcio.Requests())
}

// A cancelled run stops retrying rather than sleeping out its backoff.
func TestFulcioRetryStopsWhenTheContextIsCancelled(t *testing.T) {
	t.Parallel()
	fulcio := newFakeFulcio(t, nil)
	fulcio.FailNext(10)
	token := unverifiedJWT(t, map[string]any{"email": "alice@acme.com", "exp": time.Now().Add(time.Hour).Unix()})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signers, err := loadSigners(ctx, staticFulcioSignerOptions(fulcio.URL, &token),
		options.KMSSignerProviderOptions{}, onlyFulcio,
		withFulcioRetrySleep(func(c context.Context, _ time.Duration) error { cancel(); return c.Err() }))
	require.NoError(t, err)

	_, err = signers[0].Sign(bytes.NewBufferString("payload"))
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Len(t, fulcio.Requests(), 1, "no second request after the run was cancelled")
}
