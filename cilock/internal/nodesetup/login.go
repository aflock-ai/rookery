// Copyright 2026 TestifySec, Inc.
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

//go:build unix

package nodesetup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Login is one platform's record in the invoking user's cilock login: the
// platform, the working tenant `cilock use` chose, and the email. Setup never
// reads the token.
type Login struct {
	PlatformURL string `json:"platform_url"`
	TenantID    string `json:"tenant_id,omitempty"`
	TenantName  string `json:"tenant_name,omitempty"`
	Email       string `json:"email,omitempty"`
}

type loginFile struct {
	Credentials     map[string]Login `json:"credentials"`
	CurrentPlatform string           `json:"current_platform,omitempty"`
}

// loginFiles are cilock's own store and the shared judge session, in the
// order cilock prefers them.
var loginFiles = []string{".config/cilock/credentials.json", ".config/judge/session.json"}

const maxLoginBytes = 1 << 20

// ReadLogin reads the invoking user's login records from their home, as
// root, read only. Each file must be a regular file owned by uid: root never
// follows a link the user planted, and never reads a file the user does not
// own as if it were their login. A missing file is no login, not an error.
func ReadLogin(home string, uid int) (map[string]Login, string, error) {
	records, current := map[string]Login{}, ""
	for _, rel := range loginFiles {
		f, err := readOwned(home, rel, uid)
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, "", err
		}
		for url, l := range f.Credentials {
			if _, seen := records[norm(url)]; !seen {
				l.PlatformURL = norm(url)
				records[norm(url)] = l
			}
		}
		if current == "" {
			current = norm(f.CurrentPlatform)
		}
	}
	return records, current, nil
}

func norm(u string) string { return strings.TrimRight(strings.TrimSpace(u), "/") }

// readOwned opens home/rel one component at a time, each relative to the
// directory before it and with O_NOFOLLOW, so a symlink at .config or
// .config/cilock is refused like one at the file itself: O_NOFOLLOW on the
// whole path covers only its last component.
func readOwned(home, rel string, uid int) (*loginFile, error) {
	p := filepath.Join(home, rel)
	dir, err := unix.Open(home, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("reading the login at %s: %w", p, err)
	}
	parts := strings.Split(rel, "/")
	for _, c := range parts[:len(parts)-1] {
		next, oerr := unix.Openat(dir, c, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(dir)
		if errors.Is(oerr, unix.ENOENT) {
			return nil, os.ErrNotExist
		} else if oerr != nil {
			return nil, fmt.Errorf("reading the login at %s: %s is a link or not a directory: %w", p, c, oerr)
		}
		dir = next
	}
	// O_NONBLOCK: the user owns this path, and a blocking open of a FIFO
	// would hang setup before the regular-file check below could refuse it.
	// It changes nothing for the regular file that check admits.
	fd, err := unix.Openat(dir, parts[len(parts)-1], unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	_ = unix.Close(dir)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("reading the login at %s: %w", p, err)
	}
	f := os.NewFile(uintptr(fd), p)
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || int(st.Uid) != uid {
		return nil, fmt.Errorf("the login at %s is not a regular file owned by the user who ran sudo; not reading it", p)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxLoginBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxLoginBytes {
		return nil, fmt.Errorf("the login at %s is over %d bytes; not reading it", p, maxLoginBytes)
	}
	var lf loginFile
	if err := json.Unmarshal(b, &lf); err != nil {
		return nil, fmt.Errorf("the login at %s does not parse: %w", p, err)
	}
	return &lf, nil
}

// SessionFrom turns the records into Resolve's session and tenant list for one
// platform: the flag's when given, else the current one. A login scopes one
// working tenant, so that is the list; with none, the next command is named.
func SessionFrom(records map[string]Login, current, platformFlag string) (*Session, func() ([]Tenant, error)) {
	url := current
	if platformFlag != "" {
		url = norm(platformFlag)
	}
	l, ok := records[url]
	if !ok {
		return nil, nil
	}
	return &Session{PlatformURL: l.PlatformURL, Email: l.Email}, func() ([]Tenant, error) {
		if l.TenantID == "" {
			return nil, errors.New("the login has no working tenant; run cilock use as that user")
		}
		return []Tenant{{ID: l.TenantID, Name: l.TenantName}}, nil
	}
}
