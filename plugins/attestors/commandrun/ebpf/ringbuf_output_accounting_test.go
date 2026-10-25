// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package ebpf

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The drop-counter contract in bpf/openat_kprobe.bpf.c says every
// bpf_ringbuf_output that returns < 0 is counted in ringbuf_drops, and
// userspace reads that counter as "the trace is complete" when it is zero.
// A site that discards the return value loses the event with the counter
// still at zero (#12493, aflock-ai/rookery#290). This ratchet reads the C
// source, not the kernel, so it runs everywhere: every emission must be the
// condition of an `if (... < 0)` whose body bumps the counter.

var (
	ringbufOutputCall    = regexp.MustCompile(`\bbpf_ringbuf_output\s*\(`)
	ringbufOutputChecked = regexp.MustCompile(`^\s*if\s*\(\s*bpf_ringbuf_output\s*\(.*\)\s*<\s*0\s*\)\s*$`)
	bumpDropCall         = regexp.MustCompile(`^\s*bump_drop\s*\(`)
)

func TestEveryRingbufOutputCountsItsDrop(t *testing.T) {
	src, err := os.ReadFile("bpf/openat_kprobe.bpf.c")
	if err != nil {
		t.Fatalf("read BPF source: %v", err)
	}
	lines := strings.Split(string(src), "\n")
	var sites, unchecked []string
	for i, line := range lines {
		code := strings.TrimSpace(strings.SplitN(line, "//", 2)[0])
		if code == "" || !ringbufOutputCall.MatchString(code) {
			continue
		}
		sites = append(sites, line)
		if !ringbufOutputChecked.MatchString(line) {
			unchecked = append(unchecked, describeSite(i, line, "return value discarded"))
			continue
		}
		next := nextCodeLine(lines, i+1)
		if !bumpDropCall.MatchString(next) {
			unchecked = append(unchecked, describeSite(i, line, "checked but the failure branch does not bump_drop"))
		}
	}
	if len(sites) == 0 {
		t.Fatal("no bpf_ringbuf_output call found; the ratchet would pass vacuously")
	}
	if len(unchecked) > 0 {
		t.Fatalf("%d of %d bpf_ringbuf_output sites lose events without counting them:\n%s",
			len(unchecked), len(sites), strings.Join(unchecked, "\n"))
	}
}

func describeSite(i int, line, why string) string {
	return "  openat_kprobe.bpf.c:" + lineNo(i+1) + ": " + why + ": " + strings.TrimSpace(line)
}

// nextCodeLine returns the first line at or after idx that carries code.
func nextCodeLine(lines []string, idx int) string {
	for ; idx < len(lines); idx++ {
		code := strings.TrimSpace(strings.SplitN(lines[idx], "//", 2)[0])
		if code != "" {
			return lines[idx]
		}
	}
	return ""
}

func lineNo(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// A map op's result is the int its kernel function returned. Before 6.5 those
// functions were declared int, and the verifier calls them directly, so on x86
// a failure arrives zero-extended (-E2BIG as 0x00000000fffffff9) and a 64-bit
// `< 0` never sees it: on 5.15 and 6.1 every insert into a full stash failed
// uncounted (kernel matrix, 2026-10-25). Every map op whose result is read
// must go through map_op_failed, which tests the 32-bit sign.
var (
	mapOpCall    = regexp.MustCompile(`\bbpf_map_(update|delete|push|pop|peek)_elem\s*\(`)
	mapOpChecked = regexp.MustCompile(`\bmap_op_failed\s*\(\s*bpf_map_(update|delete|push|pop|peek)_elem\s*\(`)
	mapOpIgnored = regexp.MustCompile(`^\s*bpf_map_(update|delete|push|pop|peek)_elem\s*\(.*\)\s*;\s*$`)
)

func TestEveryMapOpResultIsReadAsInt(t *testing.T) {
	src, err := os.ReadFile("bpf/openat_kprobe.bpf.c")
	if err != nil {
		t.Fatalf("read BPF source: %v", err)
	}
	var checked int
	var raw []string
	for i, line := range strings.Split(string(src), "\n") {
		code := strings.TrimSpace(strings.SplitN(line, "//", 2)[0])
		if code == "" || !mapOpCall.MatchString(code) {
			continue
		}
		switch {
		case mapOpChecked.MatchString(code):
			checked++
		case mapOpIgnored.MatchString(code):
			// The result is discarded, so its width cannot mislead anything.
		default:
			raw = append(raw, describeSite(i, line, "map op result read without map_op_failed"))
		}
	}
	if checked == 0 {
		t.Fatal("no map_op_failed site found; the stash inserts must be checked through it")
	}
	if len(raw) > 0 {
		t.Fatalf("%d map op results are read as a 64-bit value, which is never negative before 6.5:\n%s",
			len(raw), strings.Join(raw, "\n"))
	}
}
