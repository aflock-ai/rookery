// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package fulcio

import (
	"context"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Signer dials Fulcio for one certificate and has no use for the connection
// afterwards. A long-lived process that builds a signer per job (judge-api
// signs every server-minted attestation this way) leaked one gRPC ClientConn
// per call: three callback-serializer goroutines that never exit, plus the
// transport's reader and writer on both ends until the channel went idle. In
// prod that was 300-1,900 goroutines an hour per pod.
func TestSignerClosesItsFulcioConnection(t *testing.T) {
	service, addr := setupFulcioTestService(t)
	defer service.server.Stop()
	token := generateTestToken("foo@example.com", "")
	provider := New(WithFulcioURL("http://"+addr), WithToken(token))

	// One call first, so lazily started package-level goroutines land in the
	// baseline rather than being counted as a leak.
	_, err := provider.Signer(context.Background())
	require.NoError(t, err)
	baseline := settledGoroutines()

	const calls = 20
	for range calls {
		_, err := provider.Signer(context.Background())
		require.NoError(t, err)
	}

	// Each leaked connection holds at least three goroutines forever, so 20
	// calls leak 60 or more. The slack absorbs runtime noise.
	const slack = 5
	require.Eventually(t, func() bool { return runtime.NumGoroutine() <= baseline+slack },
		5*time.Second, 20*time.Millisecond,
		fmt.Sprintf("goroutines did not return to baseline %d after %d Signer calls", baseline, calls))
}

// settledGoroutines lets teardown from earlier work finish before reading the
// count.
func settledGoroutines() int {
	n := runtime.NumGoroutine()
	for range 50 {
		time.Sleep(20 * time.Millisecond)
		m := runtime.NumGoroutine()
		if m == n {
			return m
		}
		n = m
	}
	return n
}
