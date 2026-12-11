// jade:ring nightly
package commandrun

import (
	"os"
	"strconv"
	"testing"
)

// The long sweep of the accounting contract against a true history: 100,000 deterministic
// histories (5,000 under -short), or ETW_FUZZ_N by hand (ETW_FUZZ_N=2000000), with no cap. The
// local ring runs a fixed corpus of 3,000 (TestETWAccountingContractHoldsAgainstAFixedCorpus).
func TestETWAccountingContractHoldsAgainstTheTrueHistory(t *testing.T) {
	n := 100_000
	if testing.Short() {
		n = 5_000
	}
	if v, err := strconv.Atoi(os.Getenv("ETW_FUZZ_N")); err == nil && v > 0 {
		n = v
	}
	runFuzzSweep(t, n)
}
