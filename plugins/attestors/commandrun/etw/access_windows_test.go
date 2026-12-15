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

// symlinkDir makes a directory symlink at link to target: os.Symlink, and mklink /D when the
// process cannot (os.Symlink needs a privilege a SYSTEM token holds but does not always enable).
func symlinkDir(link, target string) bool {
	if os.Symlink(target, link) == nil {
		return true
	}
	return exec.Command(os.Getenv("ComSpec"), "/c", "mklink", "/D", link, target).Run() == nil
}

func mustWrite(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// What a SYSTEM caller's build may use, asked of Windows, and never changed: a directory the
// token may use passes; one it may not is refused (ErrWorkdirNotUsable); a signer key the token
// may read is refused (ErrKeyReadable) whether it merely inherits the checkout's read permission or
// is named through a symlink; a key that is not there is refused; a key the token cannot read passes.
// Nothing about any access list changes: the build's logon SID is on no object afterwards.
func TestRealHostCheckBuildAccess(t *testing.T) {
	system, err := CallerIsSystem()
	if err != nil || !system {
		needSystem(t, system, err)
	}
	tok, _, err := BuildToken()
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	sid, err := BuildLogonSID(tok)
	if err != nil {
		t.Fatal(err)
	}

	open := openToGroups(t)
	if err := CheckBuildAccess(tok, open, nil); err != nil {
		t.Errorf("a directory that grants Users and Authenticated Users: %v", err)
	}
	locked := lockedDir(t)
	if err := CheckBuildAccess(tok, locked, nil); !errors.Is(err, ErrWorkdirNotUsable) {
		t.Errorf("a directory only SYSTEM and Administrators may use: %v, want ErrWorkdirNotUsable", err)
	}

	key := filepath.Join(open, "key.pem")
	mustWrite(t, key, "secret") // inherits Users read
	if r, _, err := BuildCanReadFile(tok, key); err != nil || !r {
		t.Fatalf("fixture: the inherited key should be readable by the build token (%v, %v)", r, err)
	}
	if err := CheckBuildAccess(tok, open, []string{key}); !errors.Is(err, ErrKeyReadable) {
		t.Errorf("a key that inherits the checkout's read permission: %v, want ErrKeyReadable", err)
	}
	link := filepath.Join(t.TempDir(), "kj")
	if !symlinkDir(link, open) {
		t.Fatal("could not make a symlink")
	}
	if err := CheckBuildAccess(tok, open, []string{filepath.Join(link, "key.pem")}); !errors.Is(err, ErrKeyReadable) {
		t.Errorf("a key named through a symlink: %v, want ErrKeyReadable", err)
	}
	if err := CheckBuildAccess(tok, open, []string{filepath.Join(open, "no-such-key.pem")}); !errors.Is(err, ErrKeyReadable) {
		t.Errorf("a key that is not there: %v, want ErrKeyReadable (not known to be unreadable)", err)
	}
	if err := CheckBuildAccess(tok, open, []string{locked}); !errors.Is(err, ErrKeyReadable) {
		t.Errorf("a directory named as a key: %v, want ErrKeyReadable", err)
	}
	elsewhere := lockedDir(t)
	k2 := filepath.Join(elsewhere, "key.pem")
	mustWrite(t, k2, "secret")
	if err := CheckBuildAccess(tok, open, []string{k2}); err != nil {
		t.Errorf("a key only SYSTEM and Administrators may read: %v", err)
	}
	for _, p := range []string{open, locked, key, k2, elsewhere} {
		if daclHasSID(t, p, sid) {
			t.Errorf("%s carries an entry for the build's logon SID: cilock must change no access list", p)
		}
	}
}

// aclSet gives path a protected DACL of SYSTEM and Administrators (full control) plus extra.
func aclSet(t *testing.T, path string, extra ...windows.EXPLICIT_ACCESS) {
	t.Helper()
	entries := make([]windows.EXPLICIT_ACCESS, 0, 2)
	for _, s := range []string{"S-1-5-18", "S-1-5-32-544"} {
		sid, _ := windows.StringToSid(s)
		entries = append(entries, windows.EXPLICIT_ACCESS{AccessPermissions: windows.GENERIC_ALL, AccessMode: windows.SET_ACCESS,
			Inheritance: windows.NO_INHERITANCE, Trustee: sidTrustee(sid)})
	}
	acl, err := windows.ACLFromEntries(append(entries, extra...), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

func authUsersGrant(rights uint32) windows.EXPLICIT_ACCESS {
	sid, _ := windows.StringToSid("S-1-5-11")
	return windows.EXPLICIT_ACCESS{AccessPermissions: windows.ACCESS_MASK(rights), AccessMode: windows.GRANT_ACCESS, Inheritance: windows.NO_INHERITANCE, Trustee: sidTrustee(sid)}
}

// A key the build may not read but may change, delete or replace is as exposed as a readable one:
// it grants itself read, or truncates the key so later runs have none, or swaps in a file it owns.
// Each right in rightsOnKey, rightsOnKeyDir and rightsAboveKeyDir, granted alone to Authenticated
// Users (which the build's token holds), must refuse the run and name the right; a key and its
// directories granting the build nothing are accepted (review rounds 36 and 37).
func TestRealHostKeyWithWriteDACIsRefused(t *testing.T) {
	system, err := CallerIsSystem()
	if err != nil || !system {
		needSystem(t, system, err)
	}
	tok, _, err := BuildToken()
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	work := openToGroups(t)
	dir := lockedDir(t)
	for _, r := range rightsOnKey {
		key := filepath.Join(dir, fmt.Sprintf("key-%x.pem", r.bit))
		mustWrite(t, key, "secret")
		aclSet(t, key, authUsersGrant(r.bit))
		err := CheckBuildAccess(tok, work, []string{key})
		if !errors.Is(err, ErrKeyReadable) || !strings.Contains(err.Error(), r.name) {
			t.Errorf("a key whose access list grants the build %q: %v, want ErrKeyReadable naming it", r.name, err)
		}
	}
	for _, r := range rightsOnKeyDir {
		sub := filepath.Join(dir, fmt.Sprintf("dir-%x", r.bit))
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		key := filepath.Join(sub, "key.pem")
		mustWrite(t, key, "secret")
		aclSet(t, key)
		aclSet(t, sub, authUsersGrant(r.bit|0x20|0x1)) // the right, with traverse and list
		err := CheckBuildAccess(tok, work, []string{key})
		if !errors.Is(err, ErrKeyReadable) || !strings.Contains(err.Error(), r.name) {
			t.Errorf("a key in a directory where the build may %q: %v, want ErrKeyReadable naming it", r.name, err)
		}
	}
	for _, r := range rightsAboveKeyDir {
		top := filepath.Join(dir, fmt.Sprintf("above-%x", r.bit))
		if err := os.Mkdir(top, 0o700); err != nil {
			t.Fatal(err)
		}
		sub := filepath.Join(top, "in")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		key := filepath.Join(sub, "key.pem")
		mustWrite(t, key, "secret")
		aclSet(t, key)
		aclSet(t, sub)
		aclSet(t, top, authUsersGrant(r.bit|0x20|0x1))
		err := CheckBuildAccess(tok, work, []string{key})
		if !errors.Is(err, ErrKeyReadable) || !strings.Contains(err.Error(), "above the key") || !strings.Contains(err.Error(), r.name) {
			t.Errorf("a key two levels under a directory where the build may %q: %v, want ErrKeyReadable naming the directory above", r.name, err)
		}
	}
	ok := filepath.Join(dir, "ok.pem")
	mustWrite(t, ok, "secret")
	aclSet(t, ok)
	if err := CheckBuildAccess(tok, work, []string{ok}); err != nil {
		t.Errorf("a key only SYSTEM and Administrators may touch: %v", err)
	}
}

// The key file and every directory above it stay open (no share-delete) from the check until the
// hold is closed, so neither the key nor any directory of its chain can be renamed or deleted in
// between, whatever rights the build's token holds on them; once released they can (review round
// 38, C1).
func TestRealHostKeyChainIsHeldWhileTheBuildRuns(t *testing.T) {
	system, err := CallerIsSystem()
	if err != nil || !system {
		needSystem(t, system, err)
	}
	tok, _, err := BuildToken()
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	work := openToGroups(t)
	dir := lockedDir(t)
	top := filepath.Join(dir, "state")
	in := filepath.Join(top, "keys")
	if err := os.MkdirAll(in, 0o700); err != nil {
		t.Fatal(err)
	}
	aclSet(t, top)
	aclSet(t, in)
	key := filepath.Join(in, "key.pem")
	mustWrite(t, key, "secret")
	aclSet(t, key)
	hold, err := HoldBuildAccess(tok, work, []string{key})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{key, in, top} {
		if err := os.Rename(p, p+"-moved"); err == nil {
			_ = os.Rename(p+"-moved", p)
			hold.Close()
			t.Fatalf("%s was renamed while the check's hold was open", p)
		}
	}
	if err := os.Remove(key); err == nil {
		hold.Close()
		t.Fatal("the key was deleted while the check's hold was open")
	}
	hold.Close()
	hold.Close() // idempotent
	if err := os.Rename(top, top+"-moved"); err != nil {
		t.Errorf("after release the directory could not be renamed: %v", err)
	}
}

// A directory whose access list grants the build Modify but whose mandatory label is High is not
// writable by the medium-integrity build token (no write up), and BuildCanUse must say so: the
// label is part of the descriptor it asks AccessCheck about (review 1 of slice 5).
func TestRealHostBuildCanUseHonoursTheIntegrityLabel(t *testing.T) {
	system, err := CallerIsSystem()
	if err != nil || !system {
		needSystem(t, system, err)
	}
	tok, _, err := BuildToken()
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	dir := openToGroups(t)
	if err := BuildCanUse(tok, dir); err != nil {
		t.Fatalf("fixture: the open directory should be usable before its label is raised: %v", err)
	}
	// The High mandatory label with no-write-up, from its SDDL form.
	labelSD, err := windows.SecurityDescriptorFromString("S:(ML;;NW;;;HI)")
	if err != nil {
		t.Fatal(err)
	}
	sacl, _, err := labelSD.SACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.LABEL_SECURITY_INFORMATION, nil, nil, nil, sacl); err != nil {
		t.Fatalf("raise the directory's label to High: %v", err)
	}
	if err := BuildCanUse(tok, dir); err == nil {
		t.Errorf("BuildCanUse accepted a High-labelled directory for a medium build token")
	}
}
