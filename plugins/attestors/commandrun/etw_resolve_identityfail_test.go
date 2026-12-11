// jade:ring local

package commandrun

import (
	"errors"
	"io/fs"
	"os/exec"
	"testing"
)

// In a case-sensitive directory C:\work and C:\WORK are two directories, each with its own git.exe. When
// the file identities cannot be read, the resolver cannot say the current-directory hit and the PATH
// hit are one file, and the answer that refuses is the one that keeps ErrDot; comparing the spellings
// without case called them one and cleared it (review round 4 of the core).
func TestEtwResolveAFailingIdentityLookupKeepsErrDot(t *testing.T) {
	probe := func(p string) error {
		switch p {
		case `C:\work\git.exe`, `C:\WORK\git.exe`:
			return nil
		}
		return fs.ErrNotExist
	}
	failing := func(string) (string, error) { return "", errors.New("the file could not be opened for its identity") }
	r := etwResolver{PathEnv: `C:\WORK`, PathExt: ".EXE", Dir: `C:\x`, Cwd: `C:\work`, Probe: probe, Identity: failing}
	if got, err := r.Resolve("git"); !errors.Is(err, exec.ErrDot) {
		t.Errorf("a failing identity lookup: %q, %v, want ErrDot (the two hits are not known to be one file)", got, err)
	}
	// the same spelling is one file even when the lookup fails
	r2 := etwResolver{PathEnv: `C:\work`, PathExt: ".EXE", Dir: `C:\x`, Cwd: `C:\work`, Probe: probe, Identity: failing}
	if got, err := r2.Resolve("git"); err != nil || got != `C:\work\git.exe` {
		t.Errorf("one spelling is one file: %q, %v, want C:\\work\\git.exe and no error", got, err)
	}
	// two names with the same identity are one file (a hard link), and two with different ones are not
	same := func(string) (string, error) { return "vol1:file5", nil }
	r.Identity = same
	if got, err := r.Resolve("git"); errors.Is(err, exec.ErrDot) {
		t.Errorf("one identity: %q, %v, want no ErrDot", got, err)
	}
	r.Identity = func(p string) (string, error) {
		if p == `C:\WORK\git.exe` {
			return "vol1:file6", nil
		}
		return "vol1:file5", nil
	}
	if got, err := r.Resolve("git"); !errors.Is(err, exec.ErrDot) {
		t.Errorf("two identities: %q, %v, want ErrDot", got, err)
	}
}

// With no identity callback at all two spellings that differ only in case are two files in a case-sensitive
// directory: ErrDot stays (issue 25634, item 4).
func TestEtwResolveANilIdentityKeepsErrDotForTwoCaseSpellings(t *testing.T) {
	probe := func(p string) error {
		switch p {
		case `C:\work\git.exe`, `C:\WORK\git.exe`:
			return nil
		}
		return fs.ErrNotExist
	}
	r := etwResolver{PathEnv: `C:\WORK`, PathExt: ".EXE", Dir: `C:\x`, Cwd: `C:\work`, Probe: probe}
	if got, err := r.Resolve("git"); !errors.Is(err, exec.ErrDot) {
		t.Errorf("no identity callback: %q, %v, want ErrDot", got, err)
	}
	r2 := etwResolver{PathEnv: `C:\work`, PathExt: ".EXE", Dir: `C:\x`, Cwd: `C:\work`, Probe: probe}
	// it resolves, and to that file: any other error is no answer (review 15, issue 25634 item 8)
	if got, err := r2.Resolve("git"); err != nil || got != `C:\work\git.exe` {
		t.Errorf("one spelling is one file: %q, %v, want C:\\work\\git.exe and no error", got, err)
	}
}
