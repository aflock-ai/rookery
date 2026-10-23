// jade:ring local

//go:build darwin

package enclavekey

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// startIdle runs bin as a child that waits on stdin, the state a helper is
// verified in, and returns its pid.
func startIdle(t *testing.T, bin string) int {
	t.Helper()
	c := exec.Command(bin)
	c.Env = append(os.Environ(), idleChildEnv+"=1")
	in, err := c.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = c.Wait() })
	return c.Process.Pid
}

// signedSelf is this test binary, which the darwin/arm64 linker signs ad hoc.
// An unsigned binary (darwin/amd64) cannot exercise the check, so it skips.
func signedSelf(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(codesignPath, "--verify", exe).CombinedOutput(); err != nil {
		t.Skipf("this test binary is not code-signed: %s", out)
	}
	return exe
}

var designated = regexp.MustCompile(`(?m)^(?:# )?designated => (.+)$`)

// The requirement plumbing, end to end on a live pid: the process's own
// designated requirement admits it, and the Developer ID requirement for any
// team refuses an ad-hoc signature.
func TestRequirementIsCheckedOnTheRunningProcess(t *testing.T) {
	exe := signedSelf(t)
	pid := startIdle(t, exe)
	out, err := exec.Command(codesignPath, "--display", "-r-", exe).CombinedOutput()
	if err != nil {
		t.Fatalf("codesign -d -r-: %v: %s", err, out)
	}
	m := designated.FindSubmatch(out)
	if m == nil {
		t.Fatalf("no designated requirement in %s", out)
	}
	if err := checkRequirement(pid, string(m[1])); err != nil {
		t.Fatalf("its own designated requirement refused it: %v", err)
	}
	if err := checkRequirement(pid, requirement("ABCDE12345")); err == nil {
		t.Fatal("the Developer ID requirement admitted an ad-hoc signed process")
	}
}

// The hardened runtime is required: the linker's ad-hoc signature lacks it,
// and the same code re-signed with -o runtime carries it.
func TestHardenedRuntimeIsRequired(t *testing.T) {
	exe := signedSelf(t)
	if err := checkHardenedRuntime(startIdle(t, exe)); err == nil || !strings.Contains(err.Error(), "hardened runtime") {
		t.Fatalf("a linker-signed process: %v, want a hardened-runtime refusal", err)
	}
	hardened := filepath.Join(t.TempDir(), HelperName)
	src, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.OpenFile(hardened, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(codesignPath, "--force", "--sign", "-", "--options", "runtime", hardened).CombinedOutput(); err != nil {
		t.Fatalf("re-sign with the hardened runtime: %v: %s", err, out)
	}
	if err := checkHardenedRuntime(startIdle(t, hardened)); err != nil {
		t.Fatalf("a hardened process: %v", err)
	}
}

// With the team named, a helper that is not that team's Developer ID build is
// refused by its signature: an ad-hoc build fails the requirement, not the
// missing-team check.
func TestVerifyHelperRefusesAnAdHocBuild(t *testing.T) {
	err := VerifyHelper(startIdle(t, signedSelf(t)))
	if err == nil || errors.Is(err, ErrNoTeamID) || !strings.Contains(err.Error(), `subject.OU] = "`+TeamID+`"`) {
		t.Fatalf("VerifyHelper on an ad-hoc build: %v, want a refusal by the %q Developer ID requirement", err, TeamID)
	}
}

// A cilock built before the signing team is named refuses every helper.
func TestVerifyCodeSignatureRefusesWithoutATeamID(t *testing.T) {
	if TeamID != "" {
		t.Skip("TeamID is set")
	}
	if err := VerifyHelper(startIdle(t, signedSelf(t))); !errors.Is(err, ErrNoTeamID) {
		t.Fatalf("VerifyHelper: %v, want ErrNoTeamID", err)
	}
}
