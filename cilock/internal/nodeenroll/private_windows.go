//go:build windows

package nodeenroll

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unsafe"

	"github.com/aflock-ai/rookery/cilock/internal/winfs"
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

// securityOf reads p's reparse attribute by path and reduces sd with it.
func securityOf(p string, sd *windows.SECURITY_DESCRIPTOR) (pathSecurity, error) {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return pathSecurity{}, err
	}
	attrs, err := windows.GetFileAttributes(name)
	if err != nil {
		return pathSecurity{}, err
	}
	return securityFrom(sd, attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

// securityOfHandle reads the owner, DACL and reparse attribute of the object
// h holds, whatever path now leads to it.
func securityOfHandle(h windows.Handle) (pathSecurity, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return pathSecurity{}, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return pathSecurity{}, err
	}
	return securityFrom(sd, info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

func securityFrom(sd *windows.SECURITY_DESCRIPTOR, reparse bool) (pathSecurity, error) {
	s := pathSecurity{Reparse: reparse}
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
// cli/private_storage_windows.go), through openStateDir's handle walk. An
// existing dir is left as it is: LoadState judges it.
func mkdirPrivate(dir string) error {
	h, me, created, err := openStateDir(dir, true)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	if !created {
		return nil // LoadState judges an existing dir
	}
	// What was just made is private and is not a link, by its own handle.
	return judgePrivateHeld(dir, h, me, true)
}

// openStateDir walks root to leaf one handle at a time and returns a handle
// to dir: each component is opened, or with create made private, relative to
// the handle of the component above it, with OBJ_DONT_REPARSE and without
// following a link (winfs.OpenAt), and judged through its own handle before
// the walk descends. So a junction an ordinary user planted anywhere on the
// path (ProgramData\Vendor, ProgramData\cilockd) cannot point the node at a
// directory elsewhere, and neither can an ancestor swapped for one after it
// was judged (#25398, #25445): what is made, read or written is under the
// object that was judged, wherever that object has been moved since. Every
// existing ancestor must pass checkAncestor; dir's parent, when it already
// exists, must also grant no untrusted account the right to add to, delete
// from or re-permission it (checkParentGrants). Without create a missing
// component is os.ErrNotExist. dir itself is not judged here: created reports
// whether the walk made it.
func openStateDir(dir string, create bool) (h windows.Handle, me *windows.SID, created bool, err error) {
	dir, chain, err := ancestorsOf(dir)
	if err != nil {
		return 0, nil, false, err
	}
	if me, err = currentSID(); err != nil {
		return 0, nil, false, err
	}
	var sd *windows.SECURITY_DESCRIPTOR
	if create {
		if sd, err = windows.SecurityDescriptorFromString("O:" + me.String() + "D:P(A;OICI;FA;;;" + me.String() + ")"); err != nil {
			return 0, nil, false, err
		}
	}
	root := chain[len(chain)-1]
	cur, err := openVolumeRoot(root)
	if err != nil {
		return 0, nil, false, err
	}
	defer func() { _ = windows.CloseHandle(cur) }()
	if err := judgeHeld(root, cur, me, len(chain) == 1); err != nil {
		return 0, nil, false, err
	}
	for i := len(chain) - 2; i >= 0; i-- {
		next, existed, err := openOrMakeDir(cur, chain[i], sd)
		if err != nil {
			return 0, nil, false, err
		}
		_ = windows.CloseHandle(cur) // the child is held now; its parent may go
		cur = next
		if existed { // never trusted for having been absent a moment ago
			if err := judgeHeld(chain[i], cur, me, i == 0); err != nil {
				return 0, nil, false, err
			}
		}
	}
	h, existed, err := openOrMakeDir(cur, dir, sd)
	if err != nil {
		return 0, nil, false, err
	}
	return h, me, !existed, nil
}

// judgePrivateHeld applies checkPrivateSecurity to the object h holds.
func judgePrivateHeld(p string, h windows.Handle, me *windows.SID, dir bool) error {
	s, err := securityOfHandle(h)
	if err != nil {
		return err
	}
	return checkPrivateSecurity(p, me.String(), s, dir)
}

// readStateFile reads node.json from the directory openStateDir judged, by
// handle: found is false only when the directory holds no node.json. The
// directory and the file must each be private (checkPrivateSecurity).
func readStateFile(dir string) (b []byte, found bool, err error) {
	h, me, _, err := openStateDir(dir, false)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	if err := judgePrivateHeld(dir, h, me, true); err != nil {
		return nil, false, err
	}
	p := filepath.Join(dir, stateFile)
	fh, err := winfs.OpenAtAccess(h, stateFile, nil, false, false, windows.FILE_READ_DATA)
	if errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", p, err)
	}
	f := os.NewFile(uintptr(fh), p)
	defer func() { _ = f.Close() }()
	if err := judgePrivateHeld(p, fh, me, false); err != nil {
		return nil, false, err
	}
	b, err = io.ReadAll(f)
	return b, err == nil, err
}

// writeStateFile writes node.json into the directory openStateDir judged: a
// temp file made in it by handle, private from creation, then renamed over
// node.json relative to the directory's handle (winfs.RenameAt). A temp file
// that is never renamed in is removed by its handle.
func writeStateFile(dir string, b []byte) error {
	h, me, _, err := openStateDir(dir, false)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	if err := judgePrivateHeld(dir, h, me, true); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + me.String() + "D:P(A;;FA;;;" + me.String() + ")")
	if err != nil {
		return err
	}
	tmp := ".node-" + rand.Text() + ".json"
	fh, err := winfs.OpenAtAccess(h, tmp, sd, false, true, windows.DELETE)
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Join(dir, tmp), err)
	}
	f := os.NewFile(uintptr(fh), filepath.Join(dir, tmp))
	renamed := false
	defer func() {
		if !renamed {
			_ = winfs.DeleteByHandle(fh)
		}
		_ = f.Close()
	}()
	if _, err := f.Write(b); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := winfs.RenameAt(fh, h, stateFile, true); err != nil {
		return fmt.Errorf("rename %s into %s: %w", tmp, filepath.Join(dir, stateFile), err)
	}
	renamed = true
	return nil
}

// testHookJudged, when a test sets it, runs once the walk has judged an
// existing component and still holds its handle: the race test swaps the
// component for a junction there.
var testHookJudged func(path string)

// openVolumeRoot opens the volume root itself, not a link's target. It is
// opened by its Win32 name because a drive letter is an object-manager link,
// which is how the root is reached at all; everything below it is opened
// relative to a held handle (openOrMakeDir).
func openVolumeRoot(root string) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, fmt.Errorf("open volume root %s: %w", root, err)
	}
	return h, nil
}

// openOrMakeDir opens p's last component relative to parent, or makes it
// private there (sd) when it is absent, and says whether it existed. One that
// another account makes between the open and the create is opened and
// reported as existing, so the caller judges it. With no sd nothing is made:
// an absent component is os.ErrNotExist.
func openOrMakeDir(parent windows.Handle, p string, sd *windows.SECURITY_DESCRIPTOR) (h windows.Handle, existed bool, err error) {
	name := filepath.Base(p)
	h, err = winfs.OpenAt(parent, name, nil, true, false)
	if err == nil {
		return h, true, nil
	}
	if !errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) {
		return 0, false, fmt.Errorf("%s: %w: refusing to create or read node state through it", p, err)
	}
	if sd == nil {
		return 0, false, fmt.Errorf("%s: %w", p, os.ErrNotExist)
	}
	h, err = winfs.OpenAt(parent, name, sd, true, true)
	if err == nil {
		return h, false, nil
	}
	if errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION) {
		if h, err = winfs.OpenAt(parent, name, nil, true, false); err == nil {
			return h, true, nil
		}
	}
	return 0, false, fmt.Errorf("make %s: %w", p, err)
}

// judgeHeld applies checkAncestor (no reparse point, trusted owner, no
// untrusted rename rights) to the object h holds, and for dir's parent also
// checkParentGrants.
func judgeHeld(p string, h windows.Handle, me *windows.SID, isParent bool) error {
	s, err := securityOfHandle(h)
	if err != nil {
		return err
	}
	if err := checkAncestor(p, me.String(), s); err != nil {
		return err
	}
	if isParent {
		if err := checkParentGrants(p, me.String(), s); err != nil {
			return err
		}
	}
	if testHookJudged != nil {
		testHookJudged(p)
	}
	return nil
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
