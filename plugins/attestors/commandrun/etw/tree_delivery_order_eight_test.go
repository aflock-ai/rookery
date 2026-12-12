// jade:ring nightly

//go:build etw_orders8

package etw

import (
	"fmt"
	"testing"
)

// The same property over histories of up to eight delivery units (40,320 orders each), less those
// allHistories(7) already holds, which TestTreeAttributionDoesNotDependOnDeliveryOrderSevenUnits runs
// with the same options. Not "exactly eight units": a lost close takes an eight-unit history to seven,
// and allHistories(7) never made that one.
//
// It sits behind its own build tag so the nightly ring runs it as a suite of its own, in its own job
// under its own go test bound: with the package's other searches it took the suite to the 30m bound
// on a nightly runner (one CPU at nice 19; run 48908437636, #24834). Run it by hand with
//
//	go test -tags etw_orders8 -run '^TestTreeAttributionDoesNotDependOnDeliveryOrderEightUnits$' ./etw
func TestTreeAttributionDoesNotDependOnDeliveryOrderEightUnits(t *testing.T) {
	if testing.Short() {
		t.Skip("nightly: millions of delivery orders")
	}
	// %+v prints every field of a history, so equal keys are equal histories.
	seven := map[string]bool{}
	for _, h := range allHistories(7) {
		seven[fmt.Sprintf("%+v", h)] = true
	}
	checkOrdersOf(t, 8, Options{}, func(h dHistory) bool { return !seven[fmt.Sprintf("%+v", h)] })
}
