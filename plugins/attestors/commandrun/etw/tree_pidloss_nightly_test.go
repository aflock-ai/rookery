// jade:ring nightly

package etw

import "testing"

// Every subset of the four process records of the pid-reuse model dropped, in every delivery order
// (557,400 orders): after a loss no descendant's open is attributed; with none, the exact attribution
// holds. The local ring runs the reviewed case only.
func TestTreeDimensionLostPidReuseEverySubset(t *testing.T) {
	if testing.Short() {
		t.Skip("nightly")
	}
	all := make([]int, 16)
	for i := range all {
		all[i] = i
	}
	lostPidReuse(t, all)
}
