package cli

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"github.com/aflock-ai/rookery/cilock/internal/winfs"
	"golang.org/x/sys/windows"
)

// Windows os.Mkdir/Chmod mode bits do not enforce Unix privacy. Supply a
// protected DACL at creation, not after potentially exposing evidence bytes.
func privateRunSecurity() (*windows.SECURITY_DESCRIPTOR, *windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, err
	}
	sid := user.User.Sid
	sd, err := windows.SecurityDescriptorFromString("O:" + sid.String() + "D:P(A;;FA;;;" + sid.String() + ")")
	return sd, sid, err
}

func checkPrivateRunHandle(h windows.Handle, sid *windows.SID) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	return checkPrivateRunSecurity(sd, sid)
}

func checkPrivateRunSecurity(sd *windows.SECURITY_DESCRIPTOR, sid *windows.SID) error {
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if owner == nil || !windows.EqualSid(owner, sid) || control&windows.SE_DACL_PROTECTED == 0 || acl == nil || acl.AceCount != 1 {
		return fmt.Errorf("evidence requires a protected current-user-only DACL and owner")
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(acl, 0, &ace); err != nil {
		return err
	}
	const fileAllAccess = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff
	// GetAce returns the OS-validated ACE; ACCESS_ALLOWED_ACE stores its SID at SidStart.
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != 0 || ace.Mask != fileAllAccess || !windows.EqualSid((*windows.SID)(unsafe.Pointer(&ace.SidStart)), sid) { // #nosec G103 -- native SID layout, after checking the ACE type
		return fmt.Errorf("evidence DACL is not current-user-only full access")
	}
	return nil
}

func ensureRunParent(path string, sd *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	h, err := winfs.OpenAt(0, path, nil, true, false)
	if err == nil {
		return h, nil
	}
	if !errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) && !errors.Is(err, windows.STATUS_OBJECT_PATH_NOT_FOUND) {
		return 0, err
	}
	parentPath := filepath.Dir(path)
	if parentPath == path {
		return 0, err
	}
	parent, err := ensureRunParent(parentPath, sd)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseHandle(parent) }()
	h, err = winfs.OpenAt(parent, filepath.Base(path), sd, true, true)
	if errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION) {
		return winfs.OpenAt(parent, filepath.Base(path), nil, true, false)
	}
	return h, err
}

func newPrivateRunDir(dir string) (string, error) {
	sd, sid, err := privateRunSecurity()
	if err != nil {
		return "", err
	}
	parent, err := ensureRunParent(filepath.Dir(dir), sd)
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(parent) }()
	h, err := winfs.OpenAt(parent, filepath.Base(dir), sd, true, true)
	if errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION) {
		h, err = winfs.OpenAt(parent, filepath.Base(dir), nil, true, false)
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	if err := checkPrivateRunHandle(h, sid); err != nil {
		return "", err
	}
	name := "run-" + rand.Text()
	run, err := winfs.OpenAt(h, name, sd, true, true)
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(run) }()
	if err := checkPrivateRunHandle(run, sid); err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

func writePrivateRunEnvelope(path string, body []byte) error {
	sd, sid, err := privateRunSecurity()
	if err != nil {
		return err
	}
	parent, err := winfs.OpenAt(0, filepath.Dir(path), nil, true, false)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(parent) }()
	h, err := winfs.OpenAt(parent, filepath.Base(path), sd, false, true)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), path)
	if err := checkPrivateRunHandle(h, sid); err != nil {
		_ = f.Close()
		return err
	}
	_, writeErr := f.Write(body)
	return errors.Join(writeErr, f.Sync(), f.Close())
}
