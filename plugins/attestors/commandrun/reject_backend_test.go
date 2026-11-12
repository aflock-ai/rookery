// jade:ring local
package commandrun

import "testing"

func TestRejectNonTracerBackend(t *testing.T) {
	for _, name := range []string{"", "ebpf", "ptrace", "auto"} {
		if err := RejectNonTracerBackend(name); err != nil {
			t.Errorf("%q is a tracer request and must pass: %v", name, err)
		}
	}
	for _, name := range []string{"seccomp-notify", "SECCOMP-NOTIFY", " seccomp-notify\t"} {
		if err := RejectNonTracerBackend(name); err == nil {
			t.Errorf("%q must be refused", name)
		}
	}
}
