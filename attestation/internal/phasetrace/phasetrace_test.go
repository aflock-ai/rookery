// jade:ring local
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
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func capture(t *testing.T, enabled bool) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	prevOut, prevOn := out, on.Load()
	out = &b
	on.Store(enabled)
	t.Cleanup(func() { out = prevOut; on.Store(prevOn) })
	return &b
}

func TestHasToken(t *testing.T) {
	for v, want := range map[string]bool{"": false, "1": false, "phases": true, "1,phases": true, "1, phases": true, "phasesX": false, "xphases": false} {
		if got := HasToken(v, Token); got != want {
			t.Errorf("HasToken(%q) = %v, want %v", v, got, want)
		}
	}
}

// Off, nothing is written and Begin hands back the shared no-op.
func TestOffWritesNothing(t *testing.T) {
	b := capture(t, false)
	Mark("x %d", 1)
	Begin("y")()
	if b.Len() != 0 {
		t.Fatalf("wrote %q with the switch off", b.String())
	}
}

func TestOnPrintsOneLinePerMark(t *testing.T) {
	b := capture(t, true)
	end := Begin("stage a=%d", 7)
	end()
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines: %q", len(lines), b.String())
	}
	for i, want := range []string{"begin stage a=7", "end stage a=7"} {
		if !strings.Contains(lines[i], want) || !strings.Contains(lines[i], "t=") || !strings.Contains(lines[i], "dt=") || !strings.Contains(lines[i], "heapObjects=") || !strings.Contains(lines[i], "liveAfterGC=") || !strings.Contains(lines[i], "rss=") {
			t.Errorf("line %d = %q, want %q and the memory fields", i, lines[i], want)
		}
	}
}

func TestCountIsZeroOffAndCountsOn(t *testing.T) {
	capture(t, false)
	if n := Count("k"); n != 0 {
		t.Fatalf("Count off = %d, want 0", n)
	}
	capture(t, true)
	a, b := Count("count-test"), Count("count-test")
	if b != a+1 {
		t.Fatalf("Count on = %d then %d, want consecutive", a, b)
	}
}

// dt is the stage clock: the work between two lines, not the forced
// collections the lines themselves run.
func TestStageClockChargesTheWorkNotTheMarks(t *testing.T) {
	b := capture(t, true)
	Mark("one")
	time.Sleep(60 * time.Millisecond)
	Mark("two")
	ms := regexp.MustCompile(` dt=(\d+)ms`).FindAllStringSubmatch(b.String(), -1)
	if len(ms) != 2 {
		t.Fatalf("got %d dt fields in %q", len(ms), b.String())
	}
	if dt, _ := strconv.Atoi(ms[1][1]); dt < 55 || dt > 400 {
		t.Fatalf("second dt = %dms, want about 60", dt)
	}
}

// A slow stderr is tracing cost too: the write a line makes must not be charged
// to the stage that follows it.
type slowWriter struct{ d time.Duration }

func (w slowWriter) Write(p []byte) (int, error) { time.Sleep(w.d); return len(p), nil }

func TestStageClockExcludesASlowWrite(t *testing.T) {
	var b bytes.Buffer
	capture(t, true)
	out = &teeWriter{slow: slowWriter{80 * time.Millisecond}, keep: &b}
	Mark("one") // its own write takes 80 ms
	Mark("two") // no work between the marks
	ms := regexp.MustCompile(` dt=(\d+)ms`).FindAllStringSubmatch(b.String(), -1)
	if len(ms) != 2 {
		t.Fatalf("got %d dt fields in %q", len(ms), b.String())
	}
	if dt, _ := strconv.Atoi(ms[1][1]); dt > 40 {
		t.Fatalf("second dt = %dms: the first line's 80 ms write was charged to the stage", dt)
	}
}

type teeWriter struct {
	slow slowWriter
	keep *bytes.Buffer
}

func (w *teeWriter) Write(p []byte) (int, error) {
	w.keep.Write(p)
	return w.slow.Write(p)
}

// With the trace off a Span formats and boxes nothing: the call sites of the
// verifier pay one atomic load, and no allocation, per stage.
func TestSpanOffAllocatesNothing(t *testing.T) {
	capture(t, false)
	allocs := testing.AllocsPerRun(1000, func() {
		end := Span("load attestation files", "")
		end("")
		end = Span("rego eval", "a detail")
		end("backend")
	})
	if allocs != 0 {
		t.Fatalf("an off Span allocated %v times per run, want 0", allocs)
	}
}

func TestSpanOnPrintsBeginAndEndWithDetails(t *testing.T) {
	b := capture(t, true)
	end := Span("rego eval", "attestor=command-run")
	end("compiled")
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines: %q", len(lines), b.String())
	}
	if !strings.Contains(lines[0], "begin rego eval attestor=command-run |") || !strings.Contains(lines[1], "end rego eval attestor=command-run compiled |") {
		t.Fatalf("lines = %q", lines)
	}
}
