// jade:ring local

package esobserver

import (
	"io"
	"os"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
)

// idleChildEnv turns this test binary into a child that reads its stdin to
// EOF: a stand-in observer for the code-signature tests to check.
const idleChildEnv = "ESOBSERVER_IDLE_CHILD"

// fakeObserverEnv turns this test binary into a fake observer that speaks
// the report fd and handshake (design sections 7 and 8), so Run is tested
// without a Mac. Its value picks a behaviour; fakeObserver (run_test.go,
// unix only, where Run exists) is the body.
const fakeObserverEnv = "ESOBSERVER_FAKE"

var fakeObserver func(mode string, args []string) int

// TestMain runs the tests behind testhome's guard, unless this process is a
// child a test started: an idle one, or the fake observer (run_test.go).
func TestMain(m *testing.M) {
	if _, ok := os.LookupEnv(idleChildEnv); ok {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	if mode, ok := os.LookupEnv(fakeObserverEnv); ok && fakeObserver != nil {
		os.Exit(fakeObserver(mode, os.Args[1:]))
	}
	os.Exit(testhome.Main(m))
}
