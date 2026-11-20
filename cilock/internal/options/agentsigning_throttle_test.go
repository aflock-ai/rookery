// jade:ring local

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
	"errors"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

var errThrottled = errors.New("429")

func stubExchange(t *testing.T, results []error, wait time.Duration) (calls *int, slept *[]time.Duration) {
	t.Helper()
	n, waits := 0, []time.Duration{}
	oldX, oldT, oldS := exchangeAgent, exchangeThrottled, exchangeSleep
	t.Cleanup(func() { exchangeAgent, exchangeThrottled, exchangeSleep = oldX, oldT, oldS })
	exchangeAgent = func(string, auth.AgentCredential) (auth.AgentSigningIdentity, error) {
		err := results[min(n, len(results)-1)]
		n++
		return auth.AgentSigningIdentity{}, err
	}
	exchangeThrottled = func(err error) (time.Duration, bool) { return wait, errors.Is(err, errThrottled) }
	exchangeSleep = func(d time.Duration) { waits = append(waits, d) }
	return &n, &waits
}

// A traced build of many targets exchanges once per target; a throttled
// exchange is waited out once, never failed outright, and never retried
// past one wait.
func TestExchangeWaitsOutOneThrottle(t *testing.T) {
	calls, slept := stubExchange(t, []error{errThrottled, nil}, 3*time.Second)
	if _, err := exchangeWaitingOnThrottle("https://p", auth.AgentCredential{}); err != nil {
		t.Fatal(err)
	}
	if *calls != 2 || len(*slept) != 1 || (*slept)[0] != minThrottleWait {
		t.Fatalf("calls %d, slept %v: want 2 calls and one wait raised to %s", *calls, *slept, minThrottleWait)
	}

	calls, slept = stubExchange(t, []error{errThrottled}, 20*time.Second)
	if _, err := exchangeWaitingOnThrottle("https://p", auth.AgentCredential{}); !errors.Is(err, errThrottled) {
		t.Fatalf("a second throttle must fail: %v", err)
	}
	if *calls != 2 || len(*slept) != 1 || (*slept)[0] != 20*time.Second {
		t.Fatalf("calls %d, slept %v", *calls, *slept)
	}

	calls, slept = stubExchange(t, []error{errThrottled}, 5*time.Minute)
	if _, err := exchangeWaitingOnThrottle("https://p", auth.AgentCredential{}); !errors.Is(err, errThrottled) || *calls != 1 || len(*slept) != 0 {
		t.Fatalf("a wait past %s must not be slept: err %v calls %d slept %v", maxThrottleWait, err, *calls, *slept)
	}

	rejected := errors.New("401")
	calls, _ = stubExchange(t, []error{rejected}, 0)
	if _, err := exchangeWaitingOnThrottle("https://p", auth.AgentCredential{}); !errors.Is(err, rejected) || *calls != 1 {
		t.Fatalf("a refusal that is not a throttle is retried: %v, %d calls", err, *calls)
	}
}
