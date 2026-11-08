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

package nodetpm

import (
	"encoding/binary"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// retryAttempts bounds the sends of one command; with the backoff below the last one goes out about 3 s after the
// first.
const retryAttempts = 20

// retryingTPM sends a command again when the TPM answers TPM_RC_RETRY, TPM_RC_YIELDED or TPM_RC_TESTING, the
// warnings TPM 2.0 Part 2 gives for "send it again": RETRY, the TPM could not start the command; YIELDED, it
// suspended the command after progress; TESTING, a self-test is running. A command the TPM did not start changed no
// session state, so the same bytes are sent. libtpms answered RETRY to a sign on two loaded mint workers
// (2026-11-07, TestCreateTPMDeviceKeyOnSWTPM), and a hardware TPM may too: before, the first one failed the run.
type retryingTPM struct{ t transport.TPM }

// retrySleep waits between sends; tests replace it.
var retrySleep = time.Sleep

// Retrying is t, sending each command again while the TPM asks for that (retryingTPM). Every exported function here
// wraps its own transport; a caller that runs a tpm2 command itself wraps its transport with this.
func Retrying(t transport.TPM) transport.TPM { return retrying(t) }

// retrying wraps t once.
func retrying(t transport.TPM) transport.TPM {
	if r, ok := t.(retryingTPM); ok {
		return r
	}
	return retryingTPM{t}
}

func (r retryingTPM) Send(cmd []byte) ([]byte, error) {
	delay := 5 * time.Millisecond
	for i := 1; ; i++ {
		rsp, err := r.t.Send(cmd)
		if err != nil || i == retryAttempts || !retryable(rsp) {
			return rsp, err
		}
		retrySleep(delay)
		delay = min(2*delay, 200*time.Millisecond)
	}
}

// retryable reads the response code from the 10-byte response header (tag, size, code).
func retryable(rsp []byte) bool {
	if len(rsp) < 10 {
		return false
	}
	switch tpm2.TPMRC(binary.BigEndian.Uint32(rsp[6:10])) {
	case tpm2.TPMRCRetry, tpm2.TPMRCYielded, tpm2.TPMRCTesting:
		return true
	}
	return false
}
