//go:build darwin

// jade:ring local

package commandrun

import (
	"errors"
	"testing"
)

// File reads are observed by default now, so whether the read canary may fail
// the session depends on who asked for reads. Under the default an unproven
// read channel leaves the session running with the channel unproven (coverage
// then declares file-reads-unobserved); under the explicit
// --trace-file-content opt-in it still refuses, as it always did. Not
// parallel: it swaps the package-level canary.
func TestReadCanaryFailureIsFatalOnlyUnderContentOptIn(t *testing.T) {
	orig := runReadCanary
	t.Cleanup(func() { runReadCanary = orig })
	errCanary := errors.New("file-read probe was not observed")
	runReadCanary = func(*sandboxSession) error { return errCanary }

	dir := t.TempDir()

	s, err := startSandboxSession(darwinReadConfig{workdir: dir, enabled: true})
	if err != nil {
		t.Fatalf("default reads: an unproven read channel refused the session: %v", err)
	}
	proven := s.readCapture != nil && s.readCapture.proven
	s.shutdown()
	if s.readCapture == nil {
		t.Fatal("default reads: read capture was dropped instead of kept best-effort")
	}
	if proven {
		t.Fatal("default reads: a failed canary left the read channel marked proven")
	}

	s2, err := startSandboxSession(darwinReadConfig{workdir: dir, enabled: true, captureContent: true})
	if err == nil {
		s2.shutdown()
		t.Fatal("--trace-file-content: an unproven read channel must still refuse the session")
	}
	if !errors.Is(err, errCanary) {
		t.Fatalf("--trace-file-content: refused for the wrong reason: %v", err)
	}
}
