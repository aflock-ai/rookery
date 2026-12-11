// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package etw

import (
	"errors"
	"fmt"
	"strings"
)

// ErrReparsePoint is why a path was not read: a component of it, or the file,
// is a reparse point (a symlink, a junction, a mount point, any tag). The
// tracer follows none: a build can point a path it opened at a share, or at
// other bytes, after the fact.
var ErrReparsePoint = errors.New("reparse-point: not followed by the tracer")

// ErrUnsupportedPath is why a path was not checked: it is not a drive path (or a
// GLOBALROOT device path) the walk understands, such as \\?\Volume{GUID}\. It is
// not a miss: nothing was looked at.
var ErrUnsupportedPath = errors.New("unsupported-path: not a path the tracer checks")

// ErrNotAFile says a path is there and is not a file a command can run: a directory, or a path
// whose parent component is a file. It is a confirmed answer, unlike an error that stopped the
// look (a sharing violation, an access denied).
var ErrNotAFile = errors.New("not-a-file: a directory, or a path through a file")

// ErrUnsearchable is why a bare-name lookup was refused: a PATH entry before the file
// it found is one the tracer does not search (a share, a mapped network drive, a
// drive's current directory, a path it cannot check), so which file would run is not known.
var ErrUnsearchable = errors.New("path-entry-not-searched: a PATH entry before the file found is not one the tracer searches")

// ErrNetworkPath is why a launch path was refused: it, or its drive, is on a share.
var ErrNetworkPath = errors.New("network-path: the command is on a share")

// ErrPathInterpretation is why a launch path was refused: Windows would open a
// different file than the one the tracer checked (the checked name is read in the
// extended-length namespace, where nothing is normalized; the launch is by the
// ordinary name, which Win32 normalizes: "x.exe." is "x.exe", "con" is a device,
// "x.exe:s" is a stream).
var ErrPathInterpretation = errors.New("path-interpretation: Windows would not open the file that was checked")

// reservedDOSNames are the device names Win32 opens whatever follows them, with or
// without an extension ("nul.txt" is NUL).
var reservedDOSNames = func() map[string]bool {
	m := map[string]bool{"CON": true, "PRN": true, "AUX": true, "NUL": true, "CONIN$": true, "CONOUT$": true}
	for i := '1'; i <= '9'; i++ {
		m["COM"+string(i)] = true
		m["LPT"+string(i)] = true
	}
	for _, sup := range []string{"\u00b9", "\u00b2", "\u00b3"} {
		m["COM"+sup] = true
		m["LPT"+sup] = true
	}
	return m
}()

// LaunchPathSyntax refuses, by the path's text alone, a component Win32 reads as
// something other than the name written: one with a ':' after the drive (an
// alternate data stream), one that ends in '.' or ' ' (Win32 drops them), and a
// reserved DOS device name. Windows' own reading of the whole path is compared
// separately (checkWalk, GetFullPathNameW); this rule holds where that one agrees.
func LaunchPathSyntax(path string) error {
	_, comps, ok := SplitExtended(path)
	if !ok {
		return nil // not a path the walk accepts: it is refused there
	}
	for _, c := range comps {
		switch {
		case strings.Contains(c, ":"):
			return fmt.Errorf("%q: a ':' in a name is an alternate data stream: %w", c, ErrPathInterpretation)
		case strings.HasSuffix(c, ".") || strings.HasSuffix(c, " "):
			return fmt.Errorf("%q: Windows drops a trailing '.' or ' ' from a name: %w", c, ErrPathInterpretation)
		}
		stem := c
		if i := strings.IndexByte(stem, '.'); i >= 0 {
			stem = stem[:i]
		}
		if reservedDOSNames[strings.ToUpper(strings.TrimRight(stem, " "))] {
			return fmt.Errorf("%q: a reserved DOS device name: %w", c, ErrPathInterpretation)
		}
	}
	return nil
}

// SplitExtended splits an absolute path into the root a walk starts from and
// the components below it, in the extended-length namespace: `\\?\C:\a\b` is
// (`\\?\C:\`, [a b]); a GLOBALROOT volume is its device name as the root. A
// relative or unrecognized path is ok false.
func SplitExtended(path string) (root string, comps []string, ok bool) {
	ext := ExtendedPath(path)
	var rest string
	switch {
	case strings.HasPrefix(strings.ToLower(ext), `\\?\globalroot\device\`):
		after := ext[len(`\\?\GLOBALROOT\Device\`):]
		i := strings.IndexByte(after, '\\')
		if i <= 0 {
			return "", nil, false
		}
		root, rest = ext[:len(`\\?\GLOBALROOT\Device\`)+i+1], after[i+1:]
	case strings.HasPrefix(ext, `\\?\`) && len(ext) >= 7 && ext[5] == ':' && ext[6] == '\\':
		root, rest = ext[:7], ext[7:]
	default:
		return "", nil, false
	}
	for _, c := range strings.Split(rest, `\`) {
		if c != "" {
			comps = append(comps, c)
		}
	}
	return root, comps, true
}

// ExtendedPath names path in the extended-length namespace, where Win32 does no
// normalization: "input." and "input" stay two files, and reserved names and
// trailing spaces open as written. A path already in it is returned as is.
func ExtendedPath(path string) string {
	switch {
	case strings.HasPrefix(path, `\\?\`):
		return path
	case strings.HasPrefix(path, `\\`):
		return `\\?\UNC\` + path[2:]
	case len(path) >= 3 && path[1] == ':' && path[2] == '\\':
		return `\\?\` + path
	}
	return path
}

// NTVolume is a lettered volume: its NT device name and its drive ("C:").
type NTVolume struct{ Device, Drive string }

// MapNTPath turns a kernel file name into a path a process can open. A name on
// a lettered volume becomes a drive path; a share becomes a UNC path. A disk
// volume with no drive letter (one mounted at a directory) keeps its NT name
// behind \\?\GLOBALROOT, which Win32 opens, so a real input is never dropped
// for want of a letter. Pipes, mailslots and other devices are not disk files
// (ok false).
func MapNTPath(vols []NTVolume, name string) (string, bool) {
	// Shares, mapped drives included (a mapped drive's files are named under the
	// redirector, not under a volume): a UNC form, which IsNetworkPath refuses to
	// read. Before the volumes: a mapped drive can be listed among them (its device is the
	// redirector's), and matching it there would name the share's file by a drive letter, which
	// IsNetworkPath reads as local (review round 5 of the core).
	for _, net := range []string{`\Device\Mup\`, `\Device\LanmanRedirector\`, `\Device\WebDavRedirector\`} {
		if len(name) > len(net) && strings.EqualFold(name[:len(net)], net) {
			return uncFromRedirector(name[len(net):])
		}
	}
	for _, v := range vols {
		if len(name) > len(v.Device) && strings.EqualFold(name[:len(v.Device)], v.Device) && name[len(v.Device)] == '\\' {
			return v.Drive + name[len(v.Device):], true
		}
	}
	const disk = `\Device\HarddiskVolume` // also HarddiskVolumeShadowCopyN
	// A file on it names the volume, then a separator, then a path.
	if len(name) > len(disk) && strings.EqualFold(name[:len(disk)], disk) && strings.IndexByte(name[len(disk):], '\\') > 0 {
		return `\\?\GLOBALROOT` + name, true
	}
	return "", false
}

// uncFromRedirector turns what follows a redirector device prefix into a UNC
// path. A mapped drive's name carries connection segments before the server:
// `;Z:0000000000012345` (drive and logon id) and, behind Mup,
// `;LanmanRedirector`. They are not part of the path and are dropped, and only
// leading segments that start with ';' are (a file name may hold one later). What
// is left must be a server, a share and anything below; anything else is not
// confidently a path, and is ok false (the caller signs none).
func uncFromRedirector(rest string) (string, bool) {
	parts := strings.Split(rest, `\`)
	for len(parts) > 0 && strings.HasPrefix(parts[0], ";") {
		parts = parts[1:]
	}
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	return `\\` + strings.Join(parts, `\`), true
}

// IsNetworkPath reports whether path is on a share: \\server\share, the
// \\?\UNC\ and \\.\UNC\ forms, the redirector devices behind a mapped drive
// letter, and those devices under \\?\GLOBALROOT. The collector never opens
// such a path to hash it: it would authenticate to the share as itself (a
// SYSTEM collector with its machine account), which is the server's to take,
// not the build's to cause. A path that is not recognized as one is not
// network; a mapped drive letter is caught earlier, by the kernel name.
func IsNetworkPath(path string) bool {
	l := strings.ToLower(path)
	for _, p := range []string{`\\?\unc\`, `\\.\unc\`,
		`\\?\globalroot\device\mup\`, `\\?\globalroot\device\lanmanredirector\`, `\\?\globalroot\device\webdavredirector\`,
		`\device\mup\`, `\device\lanmanredirector\`, `\device\webdavredirector\`} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	if strings.HasPrefix(l, `\\?\`) || strings.HasPrefix(l, `\\.\`) {
		return false // a device or local extended path, not UNC
	}
	return strings.HasPrefix(l, `\\`)
}

// PathInside reports whether p is dir or below it, comparing as Windows does (ignoring
// case, "/" read as "\\", a trailing separator ignored). Both must be absolute drive paths
// already made absolute and cleaned by the caller; a relative p is never inside.
func PathInside(dir, p string) bool {
	norm := func(s string) string {
		s = strings.ReplaceAll(strings.ToLower(s), "/", `\`)
		s = strings.TrimPrefix(s, `\\?\`)
		rooted := strings.HasSuffix(s, `\`)
		s = strings.TrimRight(s, `\`)
		if rooted && len(s) == 2 && s[1] == ':' {
			s += `\` // C:\ is a drive's root, and keeps its separator: "c:" alone is the drive's current directory
		}
		return s
	}
	d, q := norm(dir), norm(p)
	if len(d) < 3 || d[1] != ':' || len(q) < 3 || q[1] != ':' {
		return false
	}
	prefix := d
	if !strings.HasSuffix(prefix, `\`) {
		prefix += `\`
	}
	return q == d || strings.HasPrefix(q, prefix)
}
