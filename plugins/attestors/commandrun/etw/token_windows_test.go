// jade:ring nightly
//go:build windows

package etw

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// needSystem skips a test that needs LocalSystem. CILOCK_ETW_REQUIRE_SYSTEM=1 makes the skip a
// failure: only a harness that runs the tests as SYSTEM sets it. A hosted runner is an elevated
// administrator, not SYSTEM.
func needSystem(t *testing.T, system bool, err error) {
	t.Helper()
	if os.Getenv("CILOCK_ETW_REQUIRE_SYSTEM") == "1" {
		t.Fatalf("CILOCK_ETW_REQUIRE_SYSTEM=1 but this test needs SYSTEM (system=%v err=%v)", system, err)
	}
	t.Skipf("needs SYSTEM (system=%v err=%v)", system, err)
}

const sleepEnv = "CILOCK_ETW_SLEEP_HELPER"

func TestHelperSleep(t *testing.T) {
	if os.Getenv(sleepEnv) == "" {
		t.Skip("run by childIntegrity")
	}
	time.Sleep(30 * time.Second)
}

// childIntegrity starts this test binary under tok, reads the integrity level of
// the child's token from outside, and ends it.
func childIntegrity(t *testing.T, tok windows.Token) uint32 {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSleep$")
	cmd.Env = append(os.Environ(), sleepEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(tok)}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start under the build token: %v", err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	rid, err := ProcessIntegrityRID(uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatalf("ProcessIntegrityRID: %v", err)
	}
	return rid
}

// TestRealHostBuildTokenIsMediumWithoutAdministrators holds what BuildToken promises any caller:
// the kind it names matches the caller (SYSTEM gets LocalService with its user SID deny-only), a
// process started with it runs at medium integrity, and neither Administrators nor Performance Log
// Users is enabled in it, the two groups that may control an ETW session.
func TestRealHostBuildTokenIsMediumWithoutAdministrators(t *testing.T) {
	system, err := CallerIsSystem()
	if err != nil {
		t.Fatal(err)
	}
	tok, kind, err := BuildToken()
	if err != nil {
		t.Fatalf("BuildToken: %v", err)
	}
	defer tok.Close()
	want := TokenKindRestricted
	if system {
		want = TokenKindBuildSystemCaller
	}
	if kind != want {
		t.Errorf("BuildToken kind = %q for system=%v, want %q", kind, system, want)
	}
	// IsMember needs an impersonation token; the groups are read off the primary token instead.
	groups, err := tok.GetTokenGroups()
	if err != nil {
		t.Fatalf("GetTokenGroups: %v", err)
	}
	for _, s := range []string{"S-1-5-32-544", "S-1-5-32-559"} {
		sid, err := windows.StringToSid(s)
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range groups.AllGroups() {
			if g.Sid.Equals(sid) && g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
				t.Errorf("the build token holds %s and not deny-only (attributes %#x): a holder of TOKEN_ADJUST_GROUPS could enable it", s, g.Attributes)
			}
		}
	}
	if rid := childIntegrity(t, tok); rid != MediumIntegrity {
		t.Errorf("a process under the build token runs at integrity %#x, want medium (%#x)", rid, MediumIntegrity)
	}
}

func TestRealHostCheckSuspendedRoot(t *testing.T) {
	pid := windows.GetCurrentProcessId()
	if err := CheckSuspendedRoot(pid, false, false); err == nil {
		t.Errorf("no job: not refused")
	}
	if err := CheckSuspendedRoot(pid, true, false); err != nil {
		t.Errorf("a job and no restricted token: %v", err)
	}
	il, err := ProcessIntegrityRID(pid)
	if err != nil {
		t.Fatalf("integrity of this process: %v", err)
	}
	err = CheckSuspendedRoot(pid, true, true)
	if il == MediumIntegrity && err != nil {
		t.Errorf("a medium process was refused: %v", err)
	}
	if il != MediumIntegrity && err == nil {
		t.Errorf("integrity %#x with a restricted token was not refused", il)
	}
}
