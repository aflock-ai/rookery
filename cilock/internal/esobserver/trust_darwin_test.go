// jade:ring local

//go:build darwin

package esobserver

import (
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// startIdle runs this test binary as a child blocked on stdin, the state an
// observer is verified in, and returns its pid.
func startIdle(t *testing.T) int {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(codesignPath, "--verify", exe).CombinedOutput(); err != nil {
		t.Skipf("this test binary is not code-signed: %s", out)
	}
	c := exec.Command(exe)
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

var designated = regexp.MustCompile(`(?m)^(?:# )?designated => (.+)$`)

// The requirement is checked on the live pid: the process's own designated
// requirement admits it, and the observer requirement refuses the linker's
// ad-hoc signature, which has no team, no ES entitlement and no runtime.
func TestVerifyObserverRefusesAnAdHocProcess(t *testing.T) {
	pid := startIdle(t)
	exe, _ := os.Executable()
	out, err := exec.Command(codesignPath, "--display", "-r-", exe).CombinedOutput()
	if err != nil {
		t.Fatalf("codesign -d -r-: %v: %s", err, out)
	}
	m := designated.FindSubmatch(out)
	if m == nil {
		t.Fatalf("no designated requirement in %s", out)
	}
	if err := checkRequirement(strconv.Itoa(pid), string(m[1])); err != nil {
		t.Fatalf("its own designated requirement refused it: %v", err)
	}
	if err := VerifyObserver(pid); err == nil || !strings.Contains(err.Error(), "does not satisfy") {
		t.Fatalf("VerifyObserver on an ad-hoc process: %v, want a requirement refusal", err)
	}
	if err := checkHardenedRuntime(strconv.Itoa(pid)); err == nil {
		t.Fatal("the linker's ad-hoc signature passed the hardened-runtime check")
	}
	if err := VerifyObserverFile(exe); err == nil || !strings.Contains(err.Error(), "does not satisfy") {
		t.Fatalf("VerifyObserverFile on an ad-hoc file: %v, want a requirement refusal", err)
	}
	if err := VerifyObserverFile("1"); err == nil || !strings.Contains(err.Error(), "not absolute") {
		t.Fatalf("VerifyObserverFile on a relative path that reads as a pid: %v", err)
	}
}
