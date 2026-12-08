package winfs

import (
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// OpenAt opens, or with create makes, name as a directory or a file. With
// parent 0, name is a path made absolute and opened with OBJ_DONT_REPARSE,
// which refuses a reparse point anywhere in it. With a parent handle, name is
// one component opened relative to that handle, so it names a child of the
// object the handle pins, whatever the path to that object has become since
// it was opened. The object itself is opened, never a link's target
// (FILE_OPEN_REPARSE_POINT), and a reparse point is refused. sd is applied
// when the object is created, never afterwards by path. An existing object is
// opened for metadata only, which Windows does not share-check, so holding the
// handle does not stop a rename of the object; a child opened relative to it
// is still a child of that object, wherever it has moved.
func OpenAt(parent windows.Handle, name string, sd *windows.SECURITY_DESCRIPTOR, directory, create bool) (windows.Handle, error) {
	if parent == 0 {
		abs, err := filepath.Abs(name)
		if err != nil {
			return 0, err
		}
		if strings.HasPrefix(abs, `\\`) {
			abs = `UNC\` + strings.TrimPrefix(abs, `\\`)
		}
		name = `\??\` + abs
	} else if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\/:`) {
		return 0, fmt.Errorf("invalid path component %q", name)
	}
	ntName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: parent, ObjectName: ntName, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE, SecurityDescriptor: sd}
	oa.Length = uint32(unsafe.Sizeof(oa))
	options := uint32(windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_REPARSE_POINT)
	access := uint32(windows.READ_CONTROL | windows.SYNCHRONIZE | windows.FILE_READ_ATTRIBUTES)
	if directory {
		options |= windows.FILE_DIRECTORY_FILE
	} else {
		options |= windows.FILE_NON_DIRECTORY_FILE
	}
	disposition := uint32(windows.FILE_OPEN)
	if create {
		disposition = windows.FILE_CREATE
		access |= windows.GENERIC_WRITE
	}
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, access, &oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, disposition, options, 0, 0)
	if err != nil {
		return 0, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return 0, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return 0, fmt.Errorf("%s is a reparse point (junction or symlink)", name)
	}
	return h, nil
}
