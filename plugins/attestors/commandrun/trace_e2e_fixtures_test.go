// jade:ring local

package commandrun

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The end-to-end page-fault test (cilock/internal/pagefaulte2e) runs a real
// Policy.Verify over real command-run skeletons. It lives in the cilock module,
// which cannot build a skeleton (the split is unexported), so the skeletons and
// their companions are committed here. This test fails when the committed bytes
// drift from what the producer makes, and logs each fixture between
// FIXTURE-BEGIN and FIXTURE-END so it can be recommitted.
func TestE2EFixturesMatchTheProducer(t *testing.T) {
	for name, extra := range map[string]string{"honest": "", "shadow": "/etc/shadow"} {
		rc := syntheticTrace(30, 12, 0, extra)
		rc.traceSplitThreshold = 1024
		require.NoError(t, rc.splitTraceIfLarge())
		require.NotNil(t, rc.traceOut)
		for suffix, got := range map[string][]byte{"skeleton": rc.traceOut.skeleton, "companion": rc.traceOut.body} {
			path := filepath.Join("testdata", "e2e", name+"."+suffix+".json")
			t.Logf("FIXTURE-BEGIN %s\n%s\nFIXTURE-END", path, got)
			want, err := os.ReadFile(path)
			if err != nil {
				t.Errorf("missing fixture %s: copy it from the FIXTURE-BEGIN log above", path)
				continue
			}
			require.Equal(t, string(want), string(got), "%s drifted from the producer", path)
		}
	}
}
