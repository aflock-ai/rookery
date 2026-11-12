// jade:ring local
package cli

import (
	"context"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/stretchr/testify/require"
)

// seccomp-notify is a cache-key recorder, never a command-run tracer. The
// --capture-mode suffix must say so, in every spelling, before any attestor
// runs.
func TestCaptureModeRefusesSeccompNotifyBackend(t *testing.T) {
	for _, mode := range []string{
		"trace:seccomp-notify",
		"auto:seccomp-notify",
		"trace:SECCOMP-NOTIFY",
		"trace: seccomp-notify ",
	} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("CILOCK_TRACE_MODE", "")
			err := runRun(context.Background(), options.RunOptions{CaptureMode: mode}, []string{"true"}, map[string]bool{}, nil)
			require.Error(t, err)
			require.Contains(t, err.Error(), "not a command-run tracer: use --test-cache")
		})
	}
}
