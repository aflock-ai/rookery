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
	if cd, err := VerifyObserver(pid); err == nil || cd != "" || !strings.Contains(err.Error(), "does not satisfy") {
		t.Fatalf("VerifyObserver on an ad-hoc process: %q, %v, want no cdhash and a requirement refusal", cd, err)
	}
	if _, err := checkHardenedRuntime(strconv.Itoa(pid)); err == nil {
		t.Fatal("the linker's ad-hoc signature passed the hardened-runtime check")
	}
	if err := VerifyObserverFile(exe); err == nil || !strings.Contains(err.Error(), "does not satisfy") {
		t.Fatalf("VerifyObserverFile on an ad-hoc file: %v, want a requirement refusal", err)
	}
	if err := VerifyObserverFile("1"); err == nil || !strings.Contains(err.Error(), "not absolute") {
		t.Fatalf("VerifyObserverFile on a relative path that reads as a pid: %v", err)
	}
}

// The cdhash comes from the same codesign read that passed the runtime
// check: /usr/bin/ssh is a system binary signed with the hardened runtime.
func TestCheckHardenedRuntimeReturnsTheCDHash(t *testing.T) {
	const ssh = "/usr/bin/ssh"
	// Eligibility is decided apart from the code under test, so a regression
	// in checkHardenedRuntime fails here instead of skipping (Codex on #14825).
	out, err := exec.Command(codesignPath, "--display", "-vvv", ssh).CombinedOutput()
	if err != nil {
		t.Skipf("%s has no readable signature here: %v: %s", ssh, err, out)
	}
	if !strings.Contains(string(out), "(runtime)") {
		t.Skipf("%s is not signed with the hardened runtime here:\n%s", ssh, out)
	}
	got, err := checkHardenedRuntime(ssh)
	if err != nil {
		t.Fatalf("checkHardenedRuntime refused a hardened-runtime binary: %v", err)
	}
	if len(got) != 40 || !strings.Contains(string(out), "\nCDHash="+got+"\n") {
		t.Fatalf("cdhash %q is not the one codesign prints:\n%s", got, out)
	}
}

// The requirement refuses get-task-allow, and still compiles.
func TestRequirementRefusesGetTaskAllow(t *testing.T) {
	req := requirement(TeamID)
	if !strings.Contains(req, `!(entitlement["com.apple.security.get-task-allow"] exists)`) {
		t.Fatalf("requirement %s admits get-task-allow", req)
	}
	if out, err := exec.Command("/usr/bin/csreq", "-r", "="+req, "-t").CombinedOutput(); err != nil {
		t.Fatalf("requirement does not compile: %v: %s", err, out)
	}
}
