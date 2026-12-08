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
	return OpenAtAccess(parent, name, sd, directory, create, 0)
}

// OpenAtAccess is OpenAt asking for access too (FILE_READ_DATA to read a
// file, DELETE to rename or remove it by handle). Asking for data or delete
// access makes the open share-checked, unlike OpenAt's metadata-only one.
func OpenAtAccess(parent windows.Handle, name string, sd *windows.SECURITY_DESCRIPTOR, directory, create bool, access uint32) (windows.Handle, error) {
	if parent == 0 {
		abs, err := filepath.Abs(name)
		if err != nil {
			return 0, err
		}
		if strings.HasPrefix(abs, `\\`) {
			abs = `UNC\` + strings.TrimPrefix(abs, `\\`)
		}
		name = `\??\` + abs
	} else if err := checkComponent(name); err != nil {
		return 0, err
	}
	ntName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: parent, ObjectName: ntName, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE, SecurityDescriptor: sd}
	oa.Length = uint32(unsafe.Sizeof(oa))
	options := uint32(windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_REPARSE_POINT)
	access |= windows.READ_CONTROL | windows.SYNCHRONIZE | windows.FILE_READ_ATTRIBUTES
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

// checkComponent refuses a name that is not one plain path component.
func checkComponent(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\/:`) {
		return fmt.Errorf("invalid path component %q", name)
	}
	return nil
}

// fileRenameInformation is FILE_RENAME_INFORMATION: ReplaceIfExists is a
// BOOLEAN in a union with a ULONG, and FileName runs past the struct.
type fileRenameInformation struct {
	ReplaceIfExists uint32
	RootDirectory   windows.Handle
	FileNameLength  uint32
	FileName        [1]uint16
}

// RenameAt renames the object h holds (opened with DELETE) to name inside the
// directory dir holds, replacing what is there when replace is set. The
// target is named relative to dir's handle, never by path, so it lands in the
// directory that was judged wherever that directory has moved.
func RenameAt(h, dir windows.Handle, name string, replace bool) error {
	if err := checkComponent(name); err != nil {
		return err
	}
	u, err := windows.UTF16FromString(name)
	if err != nil {
		return err
	}
	u = u[:len(u)-1] // no terminating NUL: the length says where it ends
	var probe fileRenameInformation
	size := int(unsafe.Offsetof(probe.FileName)) + 2*len(u)
	if s := int(unsafe.Sizeof(probe)); size < s {
		size = s
	}
	buf := make([]uint64, (size+7)/8)                         // 8-aligned, as the handle field needs
	info := (*fileRenameInformation)(unsafe.Pointer(&buf[0])) // #nosec G103 -- native FILE_RENAME_INFORMATION layout
	if replace {
		info.ReplaceIfExists = 1
	}
	info.RootDirectory = dir
	info.FileNameLength = uint32(2 * len(u))
	copy(unsafe.Slice(&info.FileName[0], len(u)), u) // #nosec G103 -- FileName runs into buf, sized above
	var iosb windows.IO_STATUS_BLOCK
	return windows.NtSetInformationFile(h, &iosb, (*byte)(unsafe.Pointer(info)), uint32(size), windows.FileRenameInformation) // #nosec G103 -- the buffer above
}

// DeleteByHandle marks the object h holds (opened with DELETE) for removal
// when its last handle closes.
func DeleteByHandle(h windows.Handle) error {
	d := struct{ DeleteFile uint8 }{1} // FILE_DISPOSITION_INFO
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &d.DeleteFile, uint32(unsafe.Sizeof(d)))
}
