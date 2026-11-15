// jade:ring local

package options

import (
	"strings"
	"testing"
)

func TestTracerBackendLine(t *testing.T) {
	s := &RunSummary{Tracing: "ptrace", TracerReason: "auto; eBPF unavailable: BPF_PROG_LOAD failed: operation not permitted"}
	got := s.tracerBackendLine()
	if !strings.Contains(got, "backend=ptrace") || !strings.Contains(got, "BPF_PROG_LOAD failed") {
		t.Errorf("ptrace summary line = %q", got)
	}
	if (&RunSummary{Tracing: "ebpf"}).tracerBackendLine() != "" || (&RunSummary{}).tracerBackendLine() != "" {
		t.Error("only a ptrace run gets the tracer line")
	}
}
