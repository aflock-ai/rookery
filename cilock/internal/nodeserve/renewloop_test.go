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

package nodeserve

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/noderenew"
)

// logs collects what the loop says.
type logs struct {
	mu    sync.Mutex
	lines []string
}

func (l *logs) printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logs) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// The loop renews the node's principal when it is due and says so.
func TestTheRenewalLoopRenewsWhenDue(t *testing.T) {
	w := newWorld()
	a := w.node(t)
	var l logs
	ctx, cancel := context.WithCancel(context.Background())
	waits := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.renewLoop(ctx, time.Minute, l.printf, func(context.Context, time.Duration) bool {
			waits++
			if waits > 1 {
				cancel()
				return false
			}
			return true
		})
	}()
	<-done
	require.Equal(t, uri("b"), principal(t, a))
	require.Contains(t, l.text(), "renewed its agent principal to "+uri("b"))
}

// Failures back off instead of asking the door every tick, and success
// resets the backoff.
func TestTheRenewalLoopBacksOffOnFailure(t *testing.T) {
	w := newWorld()
	a := w.node(t)
	w.renewErr = noderenew.ErrRefused
	var l logs
	var got []time.Duration
	a.renewLoop(context.Background(), time.Minute, l.printf, func(_ context.Context, d time.Duration) bool {
		got = append(got, d)
		if len(got) == 3 {
			w.renewErr = nil
		}
		return len(got) < 6
	})
	require.Equal(t, []time.Duration{2 * time.Minute, 4 * time.Minute, 8 * time.Minute, time.Minute, time.Minute, time.Minute}, got)
	require.Contains(t, l.text(), "the platform refused the renewal")
	require.Equal(t, uri("b"), principal(t, a))
}

// The backoff is capped: a revoked node asks at most every maxRenewBackoff.
func TestTheRenewalBackoffIsCapped(t *testing.T) {
	require.Equal(t, maxRenewBackoff, renewBackoff(time.Minute, 20))
	require.Equal(t, 2*time.Minute, renewBackoff(time.Minute, 1))
	require.Equal(t, time.Minute, renewBackoff(time.Minute, 0))
}

// A node enrolled before registration ids were kept cannot renew: the loop
// says what to do once and stops, and the node keeps serving.
func TestTheRenewalLoopStopsOnANodeThatCannotRenew(t *testing.T) {
	w := newWorld()
	a := w.node(t)
	a.renewal = nil
	var l logs
	a.renewLoop(context.Background(), time.Minute, l.printf, func(context.Context, time.Duration) bool {
		t.Fatal("a node that cannot renew does not wait to try again")
		return false
	})
	require.Contains(t, l.text(), "will not renew")
	require.Empty(t, w.renewals)
	require.Equal(t, uri("a"), principal(t, a))
}

// EnableRenewal with no registration id leaves the node unable to renew.
func TestRenewalNeedsARegistrationID(t *testing.T) {
	w := newWorld()
	a := w.node(t)
	a.renewal = nil
	a.EnableRenewal(Renewal{Renewer: w})
	_, err := a.RenewIfDue(context.Background())
	require.ErrorIs(t, err, ErrRenewalUnavailable)
}
