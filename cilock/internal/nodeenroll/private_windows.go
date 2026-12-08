//go:build windows

package nodeenroll

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// currentSID is the account running this process, the one the node's files
// belong to (the service account, once cilockd runs as one).
func currentSID() (*windows.SID, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return u.User.Sid, nil
}

// checkPrivatePath reads p's owner, DACL and reparse attribute and judges them
// with checkPrivateSecurity. A missing path is os.ErrNotExist, as on Unix.
func checkPrivatePath(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	me, err := currentSID()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	s, err := securityOf(p, sd)
	if err != nil {
		return err
	}
	return checkPrivateSecurity(p, me.String(), s, fi.IsDir())
}

func securityOf(p string, sd *windows.SECURITY_DESCRIPTOR) (pathSecurity, error) {
	var s pathSecurity
	owner, _, err := sd.Owner()
	if err != nil {
		return s, err
	}
	if owner != nil {
		s.Owner = owner.String()
	}
	control, _, err := sd.Control()
	if err != nil {
		return s, err
	}
	s.Protected = control&windows.SE_DACL_PROTECTED != 0
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return s, err
	}
	attrs, err := windows.GetFileAttributes(name)
	if err != nil {
		return s, err
	}
	s.Reparse = attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
	acl, _, err := sd.DACL()
	if err != nil {
		return s, err
	}
	if acl == nil {
		s.NullDACL = true
		return s, nil
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return s, err
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE, windows.ACCESS_DENIED_ACE_TYPE:
			// Both types lay their SID out at SidStart, after GetAce validated the ACE.
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) // #nosec G103 -- native ACE layout, type checked above
			const inherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
			s.Entries = append(s.Entries, aclEntry{SID: sid.String(), Allow: ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE,
				Inherit: ace.Header.AceFlags&inherit == inherit, Mask: uint32(ace.Mask),
				InheritOnly: ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0})
		default:
			s.Entries = append(s.Entries, aclEntry{SID: "?", Unsupported: true})
		}
	}
	return s, nil
}

// mkdirPrivate makes dir with a protected DACL that grants only the current
// account, inherited by what it holds, supplied at creation so the directory is
// never readable by anyone else, even for a moment (the pattern of
// cli/private_storage_windows.go). Nothing is created until every ancestor that
// already exists is known not to be a reparse point, so a junction an ordinary
// user planted anywhere on the path (ProgramData\Vendor, ProgramData\cilockd)
// cannot make the node create a directory elsewhere with its rights. dir's
// parent is made the same private way when absent; when it already exists it
// must be owned by a trusted account and grant no untrusted one the right to
// add to, delete from or re-permission it (checkTrustedParent,
// checkParentGrants). An existing dir is left as it is: LoadState judges it.
//
// Not defended: an account that can already rewrite an ancestor swapping it
// for a link between this check and the create. That needs handle-pinned
// creation (cli/private_storage_windows.go openRunHandle); here the created
// directory is verified in place afterwards and a mismatch is an error.
func mkdirPrivate(dir string) error {
	dir, chain, err := ancestorsOf(dir)
	if err != nil {
		return err
	}
	parent := chain[0]
	me, err := currentSID()
	if err != nil {
		return err
	}
	// One pass, root to leaf: each component is judged, or made private, at the
	// moment the walk reaches it and before it descends. A component another
	// account creates while the walk is at its parent is met as an existing one
	// (ERROR_ALREADY_EXISTS) and judged, never trusted for having been absent.
	for i := len(chain) - 1; i >= 0; i-- {
		c := chain[i]
		isRoot := i == len(chain)-1
		existed, err := ensureAncestor(c, me, isRoot)
		if err != nil {
			return err
		}
		if existed && c == parent {
			if err := checkParentPath(parent, me); err != nil { // its own grants matter too
				return err
			}
		}
	}
	created, err := createPrivateDir(dir, me)
	if err != nil {
		return err
	}
	if !created {
		return nil // LoadState judges an existing dir
	}
	// What was just made is private and is not a link, by its own attributes.
	return checkPrivatePath(dir)
}

// ancestorsOf resolves dir (stateDirPath: an empty one is refused) and lists
// its ancestors, parent first and the volume root last.
func ancestorsOf(dir string) (abs string, chain []string, err error) {
	abs, err = stateDirPath(dir) // also cleans: a trailing separator would make Dir(dir) == dir
	if err != nil {
		return "", nil, err
	}
	parent := filepath.Dir(abs)
	if parent == abs {
		return "", nil, fmt.Errorf("%s is a root, not a state directory", abs)
	}
	for c := parent; ; c = filepath.Dir(c) {
		chain = append(chain, c)
		if filepath.Dir(c) == c {
			return abs, chain, nil
		}
	}
}

// checkStateAncestors is mkdirPrivate's check of an existing path, read-only:
// every ancestor of dir, the volume root included, is no reparse point and
// passes checkAncestor (judgeAncestor), and the parent passes checkParentPath.
// LoadState runs it, so a read that never went through mkdirPrivate (cilock
// node status, vouch-agent, serve, the device key) cannot be pointed by a
// junction higher up the path at another directory that is private too. Not
// defended, as in mkdirPrivate: an account that can already rewrite an
// ancestor swapping it for a link between this check and the read.
func checkStateAncestors(dir string) error {
	_, chain, err := ancestorsOf(dir)
	if err != nil {
		return err
	}
	me, err := currentSID()
	if err != nil {
		return err
	}
	for i := len(chain) - 1; i >= 0; i-- {
		if err = judgeAncestor(chain[i], me); err != nil {
			return err
		}
	}
	return checkParentPath(chain[0], me)
}

// ensureAncestor makes sure c exists and may hold the node's state: an existing
// c is judged (not a reparse point, checkAncestor), a missing one is made
// private. It reports whether c was there before. A volume root is only judged.
func ensureAncestor(c string, me *windows.SID, isRoot bool) (existed bool, err error) {
	name, err := windows.UTF16PtrFromString(c)
	if err != nil {
		return false, err
	}
	_, err = windows.GetFileAttributes(name)
	switch {
	case err == nil:
		return true, judgeAncestor(c, me)
	case !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		return false, err
	case isRoot:
		return false, fmt.Errorf("%s does not exist", c)
	}
	created, err := createPrivateDir(c, me)
	if err != nil {
		return false, err
	}
	if !created { // another account got there first
		return true, judgeAncestor(c, me)
	}
	return false, nil
}

// judgeAncestor refuses a reparse point and applies checkAncestor.
func judgeAncestor(c string, me *windows.SID) error {
	name, err := windows.UTF16PtrFromString(c)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(name)
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%s is a reparse point (junction or symlink): refusing to create or read node state through it", c)
	}
	sd, err := windows.GetNamedSecurityInfo(c, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	s, err := securityOf(c, sd)
	if err != nil {
		return err
	}
	return checkAncestor(c, me.String(), s)
}

// checkParentPath judges an existing parent: its owner and its grants.
func checkParentPath(parent string, me *windows.SID) error {
	sd, err := windows.GetNamedSecurityInfo(parent, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	s, err := securityOf(parent, sd)
	if err != nil {
		return err
	}
	if err := checkTrustedParent(parent, me.String(), s); err != nil {
		return err
	}
	return checkParentGrants(parent, me.String(), s)
}

// createPrivateDir creates p with the protected, inheritable, current-account
// DACL and says whether it did: an existing p is not an error, and the caller
// judges one it did not create.
func createPrivateDir(p string, me *windows.SID) (created bool, err error) {
	sd, err := windows.SecurityDescriptorFromString("O:" + me.String() + "D:P(A;OICI;FA;;;" + me.String() + ")")
	if err != nil {
		return false, err
	}
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return false, err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err := windows.CreateDirectory(name, &sa); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
