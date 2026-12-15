// jade:ring nightly
//go:build windows

package etw

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

// The oracle the adversarial generator compares CheckBuildAccess against: a path-based open that
// follows links. It lives in a test file because the package's own sources open no path outside
// walkOpen (TestNoPathOpensOutsideTheWalk).

// BuildCanReadFile opens path (a link followed, so what is at the end of one is what is
// checked), reads the file's own descriptor through that handle, and asks Windows whether tok
// may read its data. final is the file's real path. A file that is not there is not readable.
func BuildCanReadFile(tok windows.Token, path string) (readable bool, final string, err error) {
	p, err := windows.UTF16PtrFromString(ExtendedPath(path))
	if err != nil {
		return false, "", err
	}
	h, err := windows.CreateFile(p, accReadControl|accReadAttrs, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return false, "", nil
		}
		return false, "", fmt.Errorf("open %s: %w", path, err)
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 32768)
	n, ferr := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if ferr == nil && n > 0 && int(n) < len(buf) {
		final = windows.UTF16ToString(buf[:n])
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, infoForAccessCheck)
	if err != nil {
		return false, final, fmt.Errorf("GetSecurityInfo(%s): %w", path, err)
	}
	ok, err := accessCheck(tok, sd, accReadData)
	return ok, final, err
}
