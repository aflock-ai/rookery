// jade:ring nightly
//go:build windows

package etw

import (
	"os"
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// As SYSTEM, a start inside AsBuildIdentity runs on a thread that is
// LocalService (so the image would be opened as LocalService), the build's
// restricted token is still assignable to the new process (the impersonation
// token holds the privileges CreateProcessAsUser needs), and the thread is back to
// SYSTEM afterwards. Skipped off SYSTEM, where the build does not run as LocalService.
func TestRealHostAsBuildIdentityLaunchesAsLocalService(t *testing.T) {
	system, err := CallerIsSystem()
	if err != nil {
		t.Fatal(err)
	}
	if !system {
		needSystem(t, false, nil)
	}
	var sawLS bool
	var startErr error
	// The build's token is made as SYSTEM, before impersonating, as in the tracer.
	build, _, e0 := BuildToken()
	if e0 != nil {
		t.Fatal(e0)
	}
	defer build.Close()
	err = AsBuildIdentity(func() error {
		var tok windows.Token
		if e := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok); e != nil {
			return e
		}
		defer tok.Close()
		u, e := tok.GetTokenUser()
		if e != nil {
			return e
		}
		sawLS = u.User.Sid.IsWellKnown(windows.WinLocalServiceSid)

		cmd := exec.Command(os.Getenv("ComSpec"), "/c", "exit 0")
		cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(build)}
		if startErr = cmd.Start(); startErr == nil {
			startErr = cmd.Wait() // the child must run and exit 0, not only start
		}
		return nil
	})
	if err != nil {
		t.Fatalf("AsBuildIdentity: %v", err)
	}
	if !sawLS {
		t.Fatal("the thread inside AsBuildIdentity was not LocalService")
	}
	if startErr != nil {
		t.Fatalf("starting a child with the build's restricted token as the impersonated LocalService failed: %v", startErr)
	}
	var tok windows.Token
	if e := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok); e == nil {
		tok.Close()
		t.Fatal("the thread still carries an impersonation token after AsBuildIdentity")
	}
	t.Logf("as SYSTEM: the launch thread was LocalService, a child started with the restricted build token, and the thread reverted")
}
