// jade:ring local

package commandrun

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

// A command that could not be started returns an error carrying ErrCommandNotStarted, so the run signs
// nothing for a step that never ran; a command that ran and failed does not carry it, and is recorded
// as before.
func TestAStartFailureIsACommandThatNeverStarted(t *testing.T) {
	dir := t.TempDir()
	notExec := filepath.Join(dir, "not-a-program")
	if err := os.WriteFile(notExec, []byte("not a program\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	actx, err := attestation.NewContext("never", []attestation.Attestor{}, attestation.WithWorkingDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	rc := New(WithCommand([]string{notExec}), WithSilent(true))
	err = rc.Attest(actx)
	if err == nil || !errors.Is(err, ErrCommandNotStarted) || !errors.Is(err, attestation.ErrCommandNotStarted) {
		t.Fatalf("Attest of a file that cannot be executed: %v, want an error carrying ErrCommandNotStarted", err)
	}

	if runtime.GOOS == "windows" {
		return
	}
	actx, err = attestation.NewContext("ran", []attestation.Attestor{}, attestation.WithWorkingDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	rc = New(WithCommand([]string{"sh", "-c", "exit 3"}), WithSilent(true))
	if err := rc.Attest(actx); errors.Is(err, ErrCommandNotStarted) {
		t.Fatalf("a command that ran and exited 3 was reported as never started: %v", err)
	}
}

func TestNotStartedKeepsTheErrorAndAddsTheSentinel(t *testing.T) {
	if notStarted(nil) != nil {
		t.Fatal("notStarted(nil) is not nil")
	}
	cause := notAttestable("refused")
	err := notStarted(cause)
	if !errors.Is(err, ErrCommandNotStarted) || !errors.Is(err, ErrNotAttestable) || !errors.Is(err, cause) {
		t.Fatalf("notStarted(%v) = %v: lost the sentinel or the cause", cause, err)
	}
}
