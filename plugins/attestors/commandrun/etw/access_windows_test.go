// jade:ring nightly
//go:build windows

package etw

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// buildModify is FILE_GENERIC_READ|WRITE|EXECUTE and DELETE (icacls "M"): the rights a fixture
// grants a group so the build's token may use a directory.
const buildModify = 0x1301BF

const grantProbeEnv = "CILOCK_ETW_GRANT_PROBE_DIR"

func errnoOf(err error) uint32 {
	if err == nil {
		return 0
	}
	var en windows.Errno
	if errors.As(err, &en) {
		return uint32(en)
	}
	return 1
}

// TestHelperGrantProbe is the "build": it reads a file the tracer put in the
// directory, creates a new one, reads the directory's listing, and opens its own
// token, and prints the Windows error of each.
func TestHelperGrantProbe(t *testing.T) {
	dir := os.Getenv(grantProbeEnv)
	if dir == "" {
		t.Skip("run by TestRealHostBuildGrant")
	}
	_, rerr := os.ReadFile(filepath.Join(dir, "f.txt"))
	werr := os.WriteFile(filepath.Join(dir, "w.txt"), []byte("built"), 0o600)
	_, lerr := os.ReadDir(dir)
	var self windows.Token
	serr := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &self)
	if serr == nil {
		self.Close()
	}
	fmt.Printf("GRANTPROBE read=%d write=%d list=%d selftoken=%d\n", errnoOf(rerr), errnoOf(werr), errnoOf(lerr), errnoOf(serr))
}

type grantProbe struct{ read, write, list, selftoken uint32 }

func runGrantProbe(t *testing.T, dir string, tok windows.Token) grantProbe {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperGrantProbe$", "-test.v")
	cmd.Env = append(os.Environ(), grantProbeEnv+"="+dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(tok)}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("grant probe did not run under the build token: %v\n%s", err, out.String())
	}
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(sc.Text(), "GRANTPROBE "); ok {
			var p grantProbe
			if _, err := fmt.Sscanf(rest, "read=%d write=%d list=%d selftoken=%d", &p.read, &p.write, &p.list, &p.selftoken); err != nil {
				t.Fatalf("probe output %q: %v", rest, err)
			}
			return p
		}
	}
	t.Fatalf("grant probe printed no result:\n%s", out.String())
	return grantProbe{}
}

// daclHasSID says whether the DACL of path holds an ACE for sid.
func daclHasSID(t *testing.T, path string, sid *windows.SID) bool {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return false
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			t.Fatalf("GetAce: %v", err)
		}
		if (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(sid) {
			return true
		}
	}
	return false
}

// lockedDir makes a directory only SYSTEM and Administrators can use, with a file in it.
func lockedDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "cilock-etw-grant-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	entries := make([]windows.EXPLICIT_ACCESS, 0, 2)
	for _, s := range []string{"S-1-5-18", "S-1-5-32-544"} {
		sid, _ := windows.StringToSid(s)
		entries = append(entries, windows.EXPLICIT_ACCESS{AccessPermissions: windows.GENERIC_ALL, AccessMode: windows.SET_ACCESS,
			Inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT, Trustee: sidTrustee(sid)})
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("input"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// openToGroups makes a directory the way a normal checkout under C:\ is: Users may
// read and execute, Authenticated Users may modify, and nothing names the build's
// own account.
func openToGroups(t *testing.T) string {
	t.Helper()
	dir := lockedDir(t)
	entries := make([]windows.EXPLICIT_ACCESS, 0, 2)
	for _, c := range []struct {
		sid  string
		mask windows.ACCESS_MASK
	}{{"S-1-5-32-545", 0x1200A9}, {"S-1-5-11", buildModify}} {
		sid, _ := windows.StringToSid(c.sid)
		entries = append(entries, windows.EXPLICIT_ACCESS{AccessPermissions: c.mask, AccessMode: windows.GRANT_ACCESS,
			Inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT, Trustee: sidTrustee(sid)})
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	old, _, _ := sd.DACL()
	acl, err := windows.ACLFromEntries(entries, old)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	// the file inside gets the entries too: what a checkout made under it would have
	acl2, _ := windows.ACLFromEntries(entries, nil)
	f := filepath.Join(dir, "f.txt")
	if err := windows.SetNamedSecurityInfo(f, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl2, nil); err != nil {
		t.Fatal(err)
	}
	return dir
}

// With no grant at all the build token (user SID deny-only) uses a directory that
// names Users or Authenticated Users, which a normal checkout does, and
// BuildCanUse says so; it refuses one that names neither, and it agrees with what a
// child under the token really can do.
func TestRealHostBuildTokenUsesADirectoryThatGrantsGroups(t *testing.T) {
	system, err := CallerIsSystem()
	if err != nil || !system {
		needSystem(t, system, err)
	}
	tok, _, err := BuildToken()
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Close()

	open := openToGroups(t)
	cerr := BuildCanUse(tok, open)
	p := runGrantProbe(t, open, tok)
	t.Logf("GROUPS-ONLY open directory: BuildCanUse=%v child=%+v", cerr, p)
	if cerr != nil {
		t.Errorf("BuildCanUse refused a directory that grants Users and Authenticated Users: %v", cerr)
	}
	if p.read != 0 || p.write != 0 || p.list != 0 || p.selftoken != 0 {
		t.Errorf("the build could not use a directory that grants Users and Authenticated Users, with no grant: %+v", p)
	}

	locked := lockedDir(t)
	cerr = BuildCanUse(tok, locked)
	p = runGrantProbe(t, locked, tok)
	t.Logf("GROUPS-ONLY locked directory: BuildCanUse=%v child=%+v", cerr, p)
	if cerr == nil {
		t.Errorf("BuildCanUse accepted a directory only SYSTEM and Administrators may use")
	}
	if p.read != 5 {
		t.Errorf("the build reached a locked directory: %+v", p)
	}
}

// Two builds never share a logon SID (the default DACL of each token names its own), and it is a
// logon SID (S-1-5-5-X-Y).
func TestRealHostLogonSIDsAreDistinct(t *testing.T) {
	system, err := CallerIsSystem()
	if err != nil || !system {
		needSystem(t, system, err)
	}
	a, _, err := BuildToken()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, _, err := BuildToken()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	sa, err := BuildLogonSID(a)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := BuildLogonSID(b)
	if err != nil {
		t.Fatal(err)
	}
	if sa.Equals(sb) {
		t.Errorf("two builds share the logon SID %s", sa)
	}
	if !strings.HasPrefix(sa.String(), "S-1-5-5-") {
		t.Errorf("the logon SID is %s", sa)
	}
}
