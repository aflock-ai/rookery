// Copyright 2026 TestifySec, Inc.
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

package options

import (
	"fmt"
	"os"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// maxThrottleWait bounds how long a run waits out a throttled exchange. The
// platform's limit is per minute, so one wait of up to that long is enough.
const (
	maxThrottleWait = 70 * time.Second
	minThrottleWait = 10 * time.Second
)

// exchangeSleep is time.Sleep; a variable for tests.
var exchangeSleep = time.Sleep

// exchangeAgent and exchangeThrottled are auth's; variables for tests.
var (
	exchangeAgent     = auth.ExchangeAgentCredential
	exchangeThrottled = auth.AgentExchangeThrottled
)

// exchangeWaitingOnThrottle exchanges the agent credential, and when the
// platform answers 429 waits out its Retry-After once and tries again. A
// build of N traced targets exchanges N times, and a burst of them is the
// caller being early, not refused: failing the build there throws away a
// gate run the platform would have admitted a minute later.
func exchangeWaitingOnThrottle(platformURL string, cred auth.AgentCredential) (auth.AgentSigningIdentity, error) {
	id, err := exchangeAgent(platformURL, cred)
	wait, throttled := exchangeThrottled(err)
	if err == nil || !throttled {
		return id, err
	}
	// The platform's Retry-After undershoots its own refill (3s against a
	// per-minute budget), so a wait shorter than minThrottleWait is raised.
	wait = max(wait, minThrottleWait)
	if wait > maxThrottleWait {
		return id, err
	}
	fmt.Fprintf(os.Stderr, "cilock: the platform rate-limited the agent credential exchange; retrying in %s\n", wait.Round(time.Second))
	exchangeSleep(wait)
	return exchangeAgent(platformURL, cred)
}
