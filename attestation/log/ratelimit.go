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

package log

import (
	"fmt"
	"sync"
	"time"
)

// now is the limiter's clock. A var so the package's tests can move it.
var now = time.Now

type warnEveryState struct {
	last       time.Time
	suppressed int
}

var (
	warnEveryMu   sync.Mutex
	warnEverySeen = map[string]*warnEveryState{}
)

// WarnEvery logs msg at warn level the first time this process asks for it,
// then at most once per interval. A line after the first carries the number
// of calls it stood in for since the previous line, as "(suppressed=N)", so
// the rate of the condition stays readable from the log. Distinct messages
// are limited independently. For conditions checked on every evaluation,
// where one line per call buries every other warning.
//
// msg is the key and is kept for the life of the process, so pass a fixed
// message: never one carrying a request ID, digest or error text.
func WarnEvery(interval time.Duration, msg string) {
	t := now()
	warnEveryMu.Lock()
	st, seen := warnEverySeen[msg]
	if seen && t.Sub(st.last) < interval {
		st.suppressed++
		warnEveryMu.Unlock()
		return
	}
	n := 0
	if seen {
		n = st.suppressed
	}
	warnEverySeen[msg] = &warnEveryState{last: t}
	warnEveryMu.Unlock()
	if n > 0 {
		Warn(fmt.Sprintf("%s (suppressed=%d)", msg, n))
		return
	}
	Warn(msg)
}

// ResetWarnEvery forgets every message WarnEvery has seen, so the next call
// for each is a first call again. For tests that assert a first warning.
func ResetWarnEvery() {
	warnEveryMu.Lock()
	warnEverySeen = map[string]*warnEveryState{}
	warnEveryMu.Unlock()
}
