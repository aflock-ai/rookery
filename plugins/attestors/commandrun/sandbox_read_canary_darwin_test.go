//go:build darwin

// jade:ring local

package commandrun

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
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

// On a starved host the read probe's report comes back long after the probe
// ran (#13320). The probe is held unreaped, so the report is still
// attributable when it lands; the canary must wait for it rather than refuse
// a working channel after one 400ms window. The report is fed by hand a full
// second late, the delivery delay measured under starvation, so the late order
// is certain. Not parallel: it points TMPDIR at its own directory so the
// canary file it must name is the only one there.
func TestReadCanaryWaitsForALateReport(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	s := &sandboxSession{
		facts:      map[int]procFacts{},
		pinned:     map[imageIdentity]pinnedImage{},
		canaryPIDs: map[int]procFacts{},
		ourPids:    map[int]bool{},
	}
	if err := s.configureReadCapture([]darwinReadConfig{{workdir: t.TempDir(), enabled: true}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.closeReadCapture)

	late := make(chan error, 1)
	go func() {
		var pid int
		var path string
		for deadline := time.Now().Add(10 * time.Second); pid == 0 || path == ""; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				late <- errors.New("the read probe never started")
				return
			}
			s.mu.Lock()
			for p := range s.canaryPIDs {
				pid = p
			}
			s.mu.Unlock()
			if m, _ := filepath.Glob(filepath.Join(tmp, "cilock-read-canary-*")); len(m) == 1 {
				path, _ = filepath.EvalSymlinks(m[0])
			}
		}
		time.Sleep(time.Second)
		s.record(sandboxEvent{pid: pid, op: opFileRead, detail: path, timestamp: time.Now().Format("2006-01-02 15:04:05.000000-0700")})
		late <- nil
	}()
	err := s.readCanary()
	if lateErr := <-late; lateErr != nil {
		t.Fatal(lateErr)
	}
	if err != nil {
		t.Fatalf("a read report delivered 1s late refused the channel: %v", err)
	}
	if !s.readCapture.proven {
		t.Fatal("the late read report did not prove the channel")
	}
}
