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

//go:build linux

package nodeinstall

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// CreatedPath records each account and workspace install and setup made, so purge deletes
// those and nothing else: an account's shape does not say who made it. Only root writes it, in a
// directory only root writes; purge refuses a record anyone else could have written.
const CreatedPath = "/etc/cilock-node/created.json"

// CreatedAccount is an account install or setup made with useradd, as it was right after.
type CreatedAccount struct {
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Home       string `json:"home"`
	RemoveHome bool   `json:"remove_home"` // useradd --create-home made the home
}

// CreatedWorkspace is a workspace setup made, and the uid that owned it.
type CreatedWorkspace struct {
	Path string `json:"path"`
	UID  string `json:"uid"`
}

type created struct {
	Accounts   []CreatedAccount   `json:"accounts"`
	Workspaces []CreatedWorkspace `json:"workspaces"`
}

// RecordAccount records name, just made by useradd, with the uid and home it has now.
func RecordAccount(h Host, name string, removeHome bool) error {
	u, err := h.LookupUser(name)
	if err != nil {
		return fmt.Errorf("recording account %s: %w", name, err)
	}
	return h.updateCreated(func(c *created) {
		c.Accounts = slices.DeleteFunc(c.Accounts, func(a CreatedAccount) bool { return a.Name == name })
		c.Accounts = append(c.Accounts, CreatedAccount{Name: name, UID: u.Uid, Home: u.HomeDir, RemoveHome: removeHome})
	})
}

// RecordWorkspace records path, just made for the account with uid.
func RecordWorkspace(h Host, path, uid string) error {
	return h.updateCreated(func(c *created) {
		c.Workspaces = slices.DeleteFunc(c.Workspaces, func(w CreatedWorkspace) bool { return w.Path == path })
		c.Workspaces = append(c.Workspaces, CreatedWorkspace{Path: path, UID: uid})
	})
}

func (h Host) updateCreated(change func(*created)) error {
	c, err := h.readCreated()
	if err != nil {
		return err
	}
	change(&c)
	return h.writeCreated(c)
}

func (h Host) writeCreated(c created) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return h.writeFile(CreatedPath, append(b, '\n'), 0o600)
}

// readCreated reads the record. Absent is an empty record; a record or directory not owned by
// root, writable by anyone else, or a symlink is refused, never read as "nothing recorded".
func (h Host) readCreated() (created, error) {
	full := h.path(CreatedPath)
	fi, err := os.Lstat(full)
	if errors.Is(err, os.ErrNotExist) {
		return created{}, nil
	} else if err != nil {
		return created{}, err
	}
	if err := h.rootOnly(full, fi, 0o644); err != nil {
		return created{}, err
	}
	if err := h.rootChain(CreatedPath); err != nil {
		return created{}, err
	}
	b, err := os.ReadFile(full) // #nosec G304 -- the fixed record path under Root
	if err != nil {
		return created{}, err
	}
	var c created
	if err := json.Unmarshal(b, &c); err != nil {
		return created{}, fmt.Errorf("%s: %w", CreatedPath, err)
	}
	return c, nil
}

// rootChain refuses p unless every directory above it is a real directory (not a symlink) that
// only root can change, so nobody else can swap one between a check of p and its use.
func (h Host) rootChain(p string) error {
	for d := filepath.Dir(filepath.Clean(p)); d != "/" && d != "."; d = filepath.Dir(d) {
		full := h.path(d)
		fi, err := os.Lstat(full)
		if err != nil {
			return err
		}
		if err := h.rootOnly(full, fi, 0o755|os.ModeDir); err != nil {
			return err
		}
	}
	return nil
}

// rootOnly refuses p unless root owns it and its mode has no bit beyond allowed.
func (h Host) rootOnly(p string, fi os.FileInfo, allowed os.FileMode) error {
	if fi.Mode()&^allowed != 0 {
		return fmt.Errorf("refusing %s: mode %v, want at most %v", p, fi.Mode(), allowed)
	}
	if owner, err := h.OwnerOf(p); err != nil || owner != 0 {
		return fmt.Errorf("refusing %s: not owned by root (%d, %v)", p, owner, err)
	}
	return nil
}
