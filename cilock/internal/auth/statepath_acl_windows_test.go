// jade:ring local

//go:build windows

package auth

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// These run only on Windows (the nightly `test cilock Windows paths` job). They
// build real directory ACLs and hand them to the real check (#11672).

func wellKnownSID(t *testing.T, kind windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	t.Helper()
	sid, err := windows.CreateWellKnownSid(kind)
	require.NoError(t, err)
	return sid
}

func currentUserSID(t *testing.T) *windows.SID {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	return user.User.Sid
}

func allowEntry(sid *windows.SID, mask windows.ACCESS_MASK) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: mask,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
}

// setProtectedDACL replaces dir's DACL with exactly the entries given and stops
// it inheriting from the parent.
func setProtectedDACL(t *testing.T, dir string, entries ...windows.EXPLICIT_ACCESS) {
	t.Helper()
	acl, err := windows.ACLFromEntries(entries, nil)
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil))
}

func privateDirWith(t *testing.T, extra ...windows.EXPLICIT_ACCESS) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	entries := append([]windows.EXPLICIT_ACCESS{
		allowEntry(currentUserSID(t), windows.GENERIC_ALL),
		allowEntry(wellKnownSID(t, windows.WinLocalSystemSid), windows.GENERIC_ALL),
	}, extra...)
	setProtectedDACL(t, dir, entries...)
	return dir
}

func TestStateDirACLAcceptsADirectoryOnlyYouCanReach(t *testing.T) {
	require.NoError(t, checkStateDirectoryACL(privateDirWith(t)))
}

func TestStateDirACLAcceptsAdministratorsAndSystem(t *testing.T) {
	dir := privateDirWith(t, allowEntry(wellKnownSID(t, windows.WinBuiltinAdministratorsSid), windows.GENERIC_ALL))
	require.NoError(t, checkStateDirectoryACL(dir))
}

// The default per-user location: a directory created under the user's config
// directory with the ACL it inherits, as the store's default path is.
func TestStateDirACLAcceptsTheDefaultPerUserDirectory(t *testing.T) {
	base, err := os.UserConfigDir()
	require.NoError(t, err)
	dir := filepath.Join(base, "cilock-acl-test-"+strconv.FormatInt(time.Now().UnixNano(), 10))
	require.NoError(t, os.MkdirAll(dir, 0o700))
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	require.NoError(t, checkStateDirectoryACL(dir))
}

func TestStateDirACLRefusesABroadEntry(t *testing.T) {
	for name, kind := range map[string]windows.WELL_KNOWN_SID_TYPE{
		"Everyone":            windows.WinWorldSid,
		"Users":               windows.WinBuiltinUsersSid,
		"Authenticated Users": windows.WinAuthenticatedUserSid,
	} {
		t.Run(name, func(t *testing.T) {
			dir := privateDirWith(t, allowEntry(wellKnownSID(t, kind), windows.GENERIC_READ))
			err := checkStateDirectoryACL(dir)
			require.Error(t, err)
			require.Contains(t, err.Error(), "icacls", "the refusal must say how to fix it")
			require.Contains(t, err.Error(), dir)
		})
	}
}

// The environment variable path must refuse too, not only the helper.
func TestExplicitStateDirectoryRefusesABroadACL(t *testing.T) {
	dir := privateDirWith(t, allowEntry(wellKnownSID(t, windows.WinWorldSid), windows.GENERIC_READ))
	t.Setenv("CILOCK_STATE_DIR", dir)
	_, err := StorePath()
	require.Error(t, err)
	require.Contains(t, err.Error(), "CILOCK_STATE_DIR")
}

func TestExplicitStateDirectoryAcceptsAPrivateACL(t *testing.T) {
	dir := privateDirWith(t)
	t.Setenv("CILOCK_STATE_DIR", dir)
	got, err := StorePath()
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, "credentials.json"), got)
}

// A NULL DACL grants every user full access.
func TestStateDirACLRefusesANullDACL(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, nil, nil))
	require.Error(t, checkStateDirectoryACL(dir))
}

// A directory whose ACL cannot be read is refused, not assumed private.
func TestStateDirACLRefusesWhenTheACLCannotBeRead(t *testing.T) {
	err := checkStateDirectoryACL(filepath.Join(t.TempDir(), "does-not-exist"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "cannot read the ACL")
}
