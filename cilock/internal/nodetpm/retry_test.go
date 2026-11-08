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

// jade:ring local

package nodetpm

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// noSleep drops the backoff for one test.
func noSleep(t *testing.T) {
	old := retrySleep
	retrySleep = func(time.Duration) {}
	t.Cleanup(func() { retrySleep = old })
}

// rsp is a bare TPM response header carrying rc.
func rsp(rc tpm2.TPMRC) []byte {
	b := make([]byte, 10)
	binary.BigEndian.PutUint16(b[0:2], uint16(tpm2.TPMSTNoSessions))
	binary.BigEndian.PutUint32(b[2:6], 10)
	binary.BigEndian.PutUint32(b[6:10], uint32(rc))
	return b
}

// scripted answers each Send with the next response and records the commands it got.
type scripted struct {
	answers [][]byte
	sent    [][]byte
}

func (s *scripted) Send(cmd []byte) ([]byte, error) {
	s.sent = append(s.sent, append([]byte(nil), cmd...))
	if len(s.answers) == 0 {
		return nil, errors.New("no more answers")
	}
	a := s.answers[0]
	s.answers = s.answers[1:]
	return a, nil
}

// A command the TPM answered RETRY, YIELDED or TESTING is sent again, byte for byte, until it is answered otherwise.
func TestRetryingResendsTheSameCommand(t *testing.T) {
	noSleep(t)
	for _, rc := range []tpm2.TPMRC{tpm2.TPMRCRetry, tpm2.TPMRCYielded, tpm2.TPMRCTesting} {
		s := &scripted{answers: [][]byte{rsp(rc), rsp(rc), rsp(tpm2.TPMRCSuccess)}}
		got, err := retrying(s).Send([]byte("cmd"))
		require.NoError(t, err)
		assert.Equal(t, rsp(tpm2.TPMRCSuccess), got, "%v", rc)
		assert.Equal(t, [][]byte{[]byte("cmd"), []byte("cmd"), []byte("cmd")}, s.sent, "%v", rc)
	}
}

// Any other answer, an error or a malformed short response goes back on the first try.
func TestRetryingPassesEverythingElseThrough(t *testing.T) {
	s := &scripted{answers: [][]byte{rsp(tpm2.TPMRCAuthFail)}}
	got, err := retrying(s).Send([]byte("cmd"))
	require.NoError(t, err)
	assert.Equal(t, rsp(tpm2.TPMRCAuthFail), got)
	assert.Len(t, s.sent, 1)

	s = &scripted{answers: [][]byte{{0x80}}}
	_, _ = retrying(s).Send([]byte("cmd"))
	assert.Len(t, s.sent, 1)

	s = &scripted{}
	_, err = retrying(s).Send([]byte("cmd"))
	require.Error(t, err)
	assert.Len(t, s.sent, 1)
}

// A TPM that never stops asking is not asked forever: the last RETRY goes back to the caller.
func TestRetryingGivesUp(t *testing.T) {
	noSleep(t)
	s := &scripted{}
	for i := 0; i < retryAttempts+5; i++ {
		s.answers = append(s.answers, rsp(tpm2.TPMRCRetry))
	}
	got, err := retrying(s).Send([]byte("cmd"))
	require.NoError(t, err)
	assert.Equal(t, rsp(tpm2.TPMRCRetry), got)
	assert.Len(t, s.sent, retryAttempts)
}

// Wrapping twice is wrapping once (every exported function wraps its transport).
func TestRetryingIsIdempotent(t *testing.T) {
	s := &scripted{}
	r := retrying(s)
	assert.Equal(t, r, retrying(r))
}

// Exactly RETRY, YIELDED and TESTING are sent again. Every other code a 12-bit response can carry, TPM_RC_FAILURE
// (the TPM is in failure mode) and the format-one codes with handle, session or parameter bits among them, goes back
// on the first try: a retry there would hide a real refusal behind 3 s of resends.
func TestRetryableIsExactlyTheResubmitWarnings(t *testing.T) {
	want := map[tpm2.TPMRC]bool{tpm2.TPMRCRetry: true, tpm2.TPMRCYielded: true, tpm2.TPMRCTesting: true}
	for rc := tpm2.TPMRC(0); rc <= 0xFFF; rc++ {
		if got := retryable(rsp(rc)); got != want[rc] {
			t.Fatalf("retryable(%#x) = %v, want %v", uint32(rc), got, want[rc])
		}
	}
	assert.False(t, retryable(rsp(tpm2.TPMRCFailure)))
	assert.False(t, retryable(rsp(tpm2.TPMRCRetry|0x10000)), "a code with bits above the 12 the TPM defines")

	s := &scripted{answers: [][]byte{rsp(tpm2.TPMRCFailure), rsp(tpm2.TPMRCSuccess)}}
	got, err := retrying(s).Send([]byte("cmd"))
	require.NoError(t, err)
	assert.Equal(t, rsp(tpm2.TPMRCFailure), got)
	assert.Len(t, s.sent, 1)
}
