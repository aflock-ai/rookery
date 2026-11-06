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

//go:build linux

package ebpf

import (
	"os"
	"strings"
	"testing"
	"time"
)

func openForTest(t *testing.T) *Consumer {
	t.Helper()
	hasCaps, capEff := bpfLoadCapabilities()
	if !hasCaps {
		skipOrFailUnprivileged(t, "runner lacks CAP_SYS_ADMIN and CAP_BPF+CAP_PERFMON ("+capEff+")")
	}
	c, err := Open()
	if err != nil && strings.HasPrefix(err.Error(), "remove memlock:") {
		skipOrFailUnprivileged(t, "cannot raise the memlock limit here: "+err.Error())
	}
	if err != nil {
		if fail, reason := embeddedLoadVerdict(err, hasCaps); fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		} else {
			skipOrFailUnprivileged(t, reason)
		}
	}
	// Registered before any skip a caller might take, so a test that gives up
	// early does not leave this consumer's probes attached for the tests after
	// it. Close is a no-op on a consumer already closed.
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// After CloseAsync has reported done, nothing of the consumer is left in the
// kernel: its tracefs return probes are gone, so a step that starts next sees
// the probes of no earlier one.
func TestCloseAsyncLeavesNoTracefsProbesBehind(t *testing.T) {
	events := ""
	for _, p := range []string{"/sys/kernel/tracing/kprobe_events", "/sys/kernel/debug/tracing/kprobe_events"} {
		if _, err := os.Stat(p); err == nil {
			events = p
			break
		}
	}
	if events == "" {
		t.Skip("no tracefs kprobe_events")
	}
	// Before 6.7 every other return of the kprobe loop is an fexit (#16766),
	// so only the forced rank 3's open pair keeps a kretprobe, which goes
	// through tracefs there (#16848: ubuntu2204 created none and skipped).
	t.Setenv(openCaptureEnv, "3")
	c := openForTest(t)
	group := c.tracefsGroup
	if b, _ := os.ReadFile(events); !strings.Contains(string(b), group) {
		t.Skipf("no tracefs probe was created for group %s (kernel default maxactive path)", group)
	}
	done := make(chan struct{})
	c.CloseAsync(func() { close(done) })
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the release did not finish")
	}
	if b, _ := os.ReadFile(events); strings.Contains(string(b), group) {
		t.Fatalf("tracefs still has probes of group %s after the release finished:\n%s", group, b)
	}
}

// Loading the programs concurrently must not cost the tracer any hook: the
// fentry/security_path_* hooks (the kernel's name for every rename,
// unlink, rmdir, chmod and link) are all loaded and attached before Open returns,
// or none is (a kernel without fentry, which the trace then reports).
func TestOpenAttachesAllPathIdentityHooksOrNone(t *testing.T) {
	c := openForTest(t)
	defer c.Close()
	// The path identities are the five security_path walkers; the sixth
	// kname walker, security_file_open's kprobe twin, names opens.
	want := 0
	for _, h := range knameHooks {
		if strings.HasPrefix(h, "fentry_security_path_") {
			want++
		}
	}
	if n := c.PathIdentityHooks(); n != 0 && n != want {
		t.Fatalf("%d of %d path identity hooks attached", n, want)
	}
}
