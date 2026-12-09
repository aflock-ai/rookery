// jade:ring local
package commandrun

import (
	"fmt"
	"os"
	"testing"

	"github.com/aflock-ai/rookery/attestation/egressguard"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/fanotify"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/internal/hosttracing"
)

// TestMain refuses host-global tracing for this whole test binary unless the
// host is isolated (#11877). Every way a test reaches eBPF or fanotify goes
// through ebpfProbe (selectTraceMode) or fanotifyProbe/fanotifyNew
// (maybeStartFanotify), so replacing those makes:
//
//   - a test that forces CILOCK_TRACE_MODE=ebpf skip in skipIfNoEBPFCaps,
//   - a traced run in the default auto mode fall back to ptrace, which hooks
//     only its own tracee,
//   - a test that needs fanotify skip on its probe.
//
// A test that saves and restores these variables restores the refusal, not
// the real probe.
//
// The tests also run behind the egress guard (#12318); on other platforms
// egress_guard_main_other_test.go installs it.
func TestMain(m *testing.M) {
	runFuseReaperIfAsked()
	runSleeperIfAsked()
	disableTelemetryForTests()
	if ok, why := hosttracing.Isolated(); !ok {
		refuseHostGlobalTracing(why)
	}
	code := egressguard.Run(m)
	removeWarmedGoCache()
	os.Exit(code)
}

func refuseHostGlobalTracing(why string) {
	reason := "host-global tracing is not armed on a shared host (#11877): " + why
	ebpfProbe = func() ebpfProbeResult {
		return ebpfProbeResult{bpfSyscallExists: true, progLoadError: reason, euid: os.Geteuid()}
	}
	fanotifyProbe = func(string) error { return fmt.Errorf("%s", reason) }
	fanotifyNew = func(string, ...string) (*fanotify.Handler, error) { return nil, fmt.Errorf("%s", reason) }
	enterMountNS = func() ([]string, func() error, error) { return nil, nil, fmt.Errorf("%s", reason) }
}

// The refusal reaches every arming entry point: eBPF is unavailable to an
// explicit request and to auto mode, and fanotify neither probes nor starts.
func TestRefuseHostGlobalTracingCoversEveryEntryPoint(t *testing.T) {
	prevE, prevP, prevN, prevNS := ebpfProbe, fanotifyProbe, fanotifyNew, enterMountNS
	t.Cleanup(func() { ebpfProbe, fanotifyProbe, fanotifyNew, enterMountNS = prevE, prevP, prevN, prevNS })
	refuseHostGlobalTracing("test")

	t.Setenv(EnvVarTraceMode, "ebpf")
	if _, err := selectTraceMode(); err == nil {
		t.Fatal("an explicit eBPF request must be refused")
	}
	t.Setenv(EnvVarTraceMode, "auto")
	if mode, err := selectTraceMode(); err != nil || mode != traceModePtrace {
		t.Fatalf("auto mode = %v, %v; want ptrace", mode, err)
	}
	t.Setenv(EnvVarFanotify, "1")
	if _, _, err := maybeStartFanotify(t.TempDir(), "", ""); err == nil {
		t.Fatal("a required fanotify gate must fail, not arm")
	}
	t.Setenv(EnvVarFanotify, "auto")
	s, out, err := maybeStartFanotify(t.TempDir(), "", "")
	if err != nil || s != nil || out.State != fanotifyUnavailable {
		t.Fatalf("auto fanotify = %v, %+v, %v; want unavailable and no session", s, out, err)
	}
}
