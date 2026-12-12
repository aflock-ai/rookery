// jade:ring local

package commandrun

import (
	"slices"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/etw"
)

// The build's output pipes still held open past the bounded drain are closed, and the end of the captured output
// may be missing: the coverage says so with its own gap, and says nothing when the drain finished (issue 25634,
// the OutputTruncated item of piece B).
func TestDeriveWindowsETWCoverageDeclaresTruncatedOutput(t *testing.T) {
	gaps := func(truncated bool) []string {
		res := etw.Result{Procs: []etw.Proc{{PID: 1, Root: true, Image: "r.exe", Start: 10, Stop: 100, Exited: true}}}
		_, dd := buildETWTree(etwBuildInput{Result: res, OutputTruncated: truncated})
		if dd.OutputTruncated != truncated {
			t.Fatalf("diagnostics outputTruncated %v, want %v", dd.OutputTruncated, truncated)
		}
		var got []string
		deriveWindowsETWCoverage(dd, func(k string, _ uint64, _ string) { got = append(got, k) }, func(k string, n uint64, _ string) {
			if n > 0 {
				got = append(got, k)
			}
		})
		return got
	}
	if got := gaps(true); !slices.Contains(got, WindowsGapOutputTruncated) {
		t.Errorf("truncated output: no %s gap in %v", WindowsGapOutputTruncated, got)
	}
	if got := gaps(false); slices.Contains(got, WindowsGapOutputTruncated) {
		t.Errorf("a drained output declares %s: %v", WindowsGapOutputTruncated, got)
	}
}
