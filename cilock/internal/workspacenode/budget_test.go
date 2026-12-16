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

package workspacenode

import (
	"context"
	"errors"
	"io/fs"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// sizes is a fake measurement: the i-th call returns script[i], and the last
// entry from then on.
type sizes struct {
	mu     sync.Mutex
	script []result
	calls  int
}

type result struct {
	n   int64
	err error
}

func (s *sizes) measure(...string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.script[min(s.calls, len(s.script)-1)]
	s.calls++
	return r.n, r.err
}

func (s *sizes) n() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// watch runs watchBudget (budget 100) over the fake until it cancels the
// fill or has measured at least calls times, and returns what it reported
// and whether it cancelled.
func watch(t *testing.T, s *sizes, calls int) (string, bool) {
	t.Helper()
	oldEvery, oldMeasure := watchEvery, measure
	watchEvery, measure = time.Millisecond, s.measure
	t.Cleanup(func() { watchEvery, measure = oldEvery, oldMeasure })
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	var cancelled atomic.Bool
	reason := watchBudget(ctx, []string{"cache", "home"}, 100, func() { cancelled.Store(true); stop() })
	deadline := time.Now().Add(10 * time.Second)
	for !cancelled.Load() && s.n() < calls {
		if time.Now().After(deadline) {
			t.Fatalf("the watcher neither cancelled nor measured %d times (measured %d)", calls, s.n())
		}
		time.Sleep(time.Millisecond)
	}
	stop()
	return reason(), cancelled.Load()
}

var (
	gone   = &fs.PathError{Op: "lstat", Path: "cache/cache/download/x/@v/v1.zip.tmp", Err: fs.ErrNotExist}
	denied = &fs.PathError{Op: "open", Path: "cache/x", Err: fs.ErrPermission}
	errIO  = errors.New("i/o error")
)

// repeat is n copies of r.
func repeat(n int, r result) []result {
	s := make([]result, 0, n)
	for range n {
		s = append(s, r)
	}
	return s
}

// A measurement that never completes stops the fill, whatever the error: an
// unmeasured fill is never left running unchecked until its final size.
func TestBudgetWatcherStopsAFillItCannotMeasure(t *testing.T) {
	for name, err := range map[string]error{"missing entry": gone, "permission": denied, "other": errIO} {
		t.Run(name, func(t *testing.T) {
			s := &sizes{script: []result{{err: err}}}
			reason, cancelled := watch(t, s, 1000)
			if !cancelled || reason != unmeasured {
				t.Fatalf("got %q cancelled=%v after %d measurements, want the fill stopped as unmeasured", reason, cancelled, s.n())
			}
		})
	}
}

// A measurement that completes, even after errors, decides: over budget
// stops the fill as over, under budget lets it run. An entry go renamed
// mid-walk is retried within the tick, any other error is not, and misses
// between complete measurements never accumulate.
func TestBudgetWatcherRetriesTransientErrors(t *testing.T) {
	under, over := result{n: 50}, result{n: 500}
	missing := repeat(measureTries*maxMissed-1, result{err: gone}) // one short of giving up
	cat := func(parts ...[]result) []result {
		var s []result
		for _, p := range parts {
			s = append(s, p...)
		}
		return s
	}
	cases := map[string]struct {
		script    []result
		want      string
		cancelled bool
	}{
		"under budget":                     {[]result{under}, "", false},
		"over budget":                      {[]result{over}, overBudget, true},
		"exactly the budget":               {[]result{{n: 100}}, "", false},
		"over after missing entries":       {cat(missing, []result{over}), overBudget, true},
		"under after missing entries":      {cat(missing, []result{under}), "", false},
		"misses reset by a measurement":    {cat(missing, []result{under}, repeat(maxMissed-1, result{err: errIO}), []result{under}, missing, []result{under}), "", false},
		"over once the misses run out":     {cat(repeat(measureTries*maxMissed, result{err: gone}), []result{over}), unmeasured, true},
		"permission is not retried a tick": {cat(repeat(maxMissed, result{err: denied}), []result{under}), unmeasured, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := &sizes{script: c.script}
			reason, cancelled := watch(t, s, len(c.script)+20)
			if reason != c.want || cancelled != c.cancelled {
				t.Fatalf("got %q cancelled=%v after %d measurements, want %q cancelled=%v", reason, cancelled, s.n(), c.want, c.cancelled)
			}
		})
	}
}
