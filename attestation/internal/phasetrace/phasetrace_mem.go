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

//go:build !js

package phasetrace

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/metrics"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	on     atomic.Bool
	mu     sync.Mutex
	out    io.Writer = os.Stderr
	seq    int
	counts = map[string]int{}

	// start is package init, the closest a library gets to process start; spent
	// is the time Mark itself took (the forced collection and the reads), which
	// the stage clock excludes so a phase line is not charged for earlier lines.
	start       = time.Now()
	spent, last time.Duration
)

func init() { on.Store(HasToken(os.Getenv(Env), Token)) }

// Capture routes phase lines to the returned buffer function with the switch set
// to enabled, and returns the restore function. Tests only.
func Capture(enabled bool) (lines func() string, restore func()) {
	var b strings.Builder
	mu.Lock()
	prevOut, prevOn := out, on.Load()
	out = &b
	mu.Unlock()
	on.Store(enabled)
	return func() string { mu.Lock(); defer mu.Unlock(); return b.String() },
		func() { on.Store(prevOn); mu.Lock(); out = prevOut; mu.Unlock() }
}

// Enabled reports whether phase lines are printed.
func Enabled() bool { return on.Load() }

// Count returns how many times key has been counted, this call included; 0
// when phase lines are off, so a label can say "hydration #2 of this
// collection" without a cost when unset.
func Count(key string) int {
	if !on.Load() {
		return 0
	}
	mu.Lock()
	defer mu.Unlock()
	counts[key]++
	return counts[key]
}

// Mark prints one phase line: the label, heap objects, the heap live after a
// forced collection, and the process RSS and its high-water mark (Linux).
func Mark(format string, a ...any) {
	if !on.Load() {
		return
	}
	label := fmt.Sprintf(format, a...)
	entered := time.Now()
	mu.Lock()
	t := entered.Sub(start) - spent // stage clock: wall minus the time earlier marks took
	mu.Unlock()
	runtime.GC()
	s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/gc/heap/live:bytes"}}
	metrics.Read(s)
	rss, hwm := procRSS()
	read := time.Since(entered)
	mu.Lock()
	defer mu.Unlock()
	seq++
	dt := t - last
	last = t
	_, _ = fmt.Fprintf(out, "pagefault-phase: %d %s | t=%dms dt=%dms mark=%dms heapObjects=%dMiB liveAfterGC=%dMiB rss=%dMiB rssHWM=%dMiB\n",
		seq, label, t.Milliseconds(), dt.Milliseconds(), read.Milliseconds(), mib(s[0]), mib(s[1]), rss>>20, hwm>>20)
	// The whole mark is tracing cost, the write included: a slow stderr must
	// not be charged to the stage that follows. (mark= above is what the line
	// itself could know: the collection and the reads.)
	spent += time.Since(entered)
}

// Begin marks the start of a stage and returns the function that marks its end;
// use it as defer phasetrace.Begin("stage")(). Off, it returns a shared no-op.
func Begin(format string, a ...any) func() {
	if !on.Load() {
		return noop
	}
	label := fmt.Sprintf(format, a...)
	Mark("begin %s", label)
	return func() { Mark("end %s", label) }
}

func noop() {}

// noopEnd is what Span hands back when the trace is off, shared so that it
// allocates nothing.
func noopEnd(string) {}

// Span marks the start of a stage and returns the function that marks its end,
// which takes a detail that is only known then (the backend that answered, a
// count). Unlike Begin it takes plain strings, not a format and arguments: a
// caller boxes and formats nothing, so with the trace off a Span costs one
// atomic load and no allocation (TestSpanOffAllocatesNothing).
//
//	end := phasetrace.Span("load attestation files", "")
//	... the stage ...
//	end("")
func Span(label, detail string) func(endDetail string) {
	if !on.Load() {
		return noopEnd
	}
	l := spanLabel(label, detail)
	Mark("begin %s", l)
	return func(endDetail string) { Mark("end %s", spanLabel(l, endDetail)) }
}

func spanLabel(label, detail string) string {
	if detail == "" {
		return label
	}
	return label + " " + detail
}

func mib(s metrics.Sample) uint64 {
	if s.Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return s.Value.Uint64() >> 20
}

// procRSS reads VmRSS and VmHWM from /proc/self/status; zero where absent.
func procRSS() (rss, hwm uint64) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, 0
	}
	for _, ln := range strings.Split(string(b), "\n") {
		var dst *uint64
		switch {
		case strings.HasPrefix(ln, "VmRSS:"):
			dst = &rss
		case strings.HasPrefix(ln, "VmHWM:"):
			dst = &hwm
		default:
			continue
		}
		var kb uint64
		if _, err := fmt.Sscanf(strings.TrimSpace(ln[strings.Index(ln, ":")+1:]), "%d", &kb); err == nil {
			*dst = kb << 10
		}
	}
	return rss, hwm
}
