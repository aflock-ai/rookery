// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// The Pushgate push credential store (#11944, option A;
// docs/design/pushgate-push-credential-out-of-remote-url.md).
//
// `cilock pushgate connect` redeems a setup link and keeps the repository's
// push credential here, so it never lands in a remote URL, a Git config value
// or argv. `cilock pushgate credential get` reads it back for git, and only for
// the exact repository it was redeemed for. One record per exact (scheme,
// host, port, path); a second connect for the same URL replaces the record,
// which is how a rotation reaches every clone at once.
//
// The file is secret-bearing: written 0600 through writeStoreFile0600, in the
// same validated state directory as the other stores, and refused on read when
// anyone but the owner can read it.

const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
	// goosWindows is runtime.GOOS on Windows, where files carry no owner-only
	// mode and the state directory's ACL is the access control.
	goosWindows = "windows"
)

// PushgateCredential is one repository's push credential.
type PushgateCredential struct {
	// Key is the exact repository URL it was redeemed for, normalized by
	// PushgateCredentialKey: scheme://host:port/path, never with userinfo.
	Key          string `json:"key"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	RepositoryID string `json:"repository_id,omitempty"`
	ConnectionID string `json:"connection_id,omitempty"`
	CredentialID string `json:"credential_id,omitempty"`
	// TenantID is the platform tenant that owns the connection, so the one whose
	// gate checks this repository's pushes. Not secret. Empty for a credential
	// redeemed before Pushgate returned it (#11995).
	TenantID string `json:"tenant_id,omitempty"`
}

type pushgateCredentialFileStore struct {
	Credentials map[string]PushgateCredential `json:"credentials"`
}

// ErrPushgateStoreUnsafe is returned when the store is readable by anyone but
// its owner. The credential is not read from it: a store others can read may
// already be compromised, and answering from it would hide that.
var ErrPushgateStoreUnsafe = errors.New("the Pushgate credential store is readable by others; fix its permissions (0600) or reconnect")

// PushgateCredentialKey normalizes a repository URL to the store's key:
// scheme, host and port (the default port made explicit) and the path, with no
// userinfo, query or fragment. It refuses anything that is not a bare https
// (or, for local tests, http) repository URL.
func PushgateCredentialKey(scheme, host, port, path string) (string, error) {
	scheme = strings.ToLower(scheme)
	if scheme != schemeHTTPS && scheme != schemeHTTP {
		return "", fmt.Errorf("unsupported scheme %q", scheme)
	}
	// Brackets belong to the authority, not the host: a caller that passes
	// "[::1]" would key it as "[[::1]]:443" and never match the store.
	if host == "" || strings.ContainsAny(host, "/@?#[]") {
		return "", errors.New("invalid host")
	}
	if port == "" {
		port = map[string]string{schemeHTTPS: "443", schemeHTTP: "80"}[scheme]
	}
	path = strings.TrimPrefix(path, "/")
	if path == "" || strings.ContainsAny(path, "?#") {
		return "", errors.New("invalid path")
	}
	// Refuse traversal SEGMENTS, not dots: GitHub allows a repository named
	// "api..v2", and refusing it would spend a single-use link for nothing.
	for _, seg := range strings.Split(path, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", errors.New("invalid path")
		}
	}
	return scheme + "://" + net.JoinHostPort(strings.ToLower(host), port) + "/" + path, nil
}

// PushgateCredentialKeyFromURL is PushgateCredentialKey for a full URL.
func PushgateCredentialKeyFromURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid repository URL")
	}
	return PushgateCredentialKey(u.Scheme, u.Hostname(), u.Port(), u.Path)
}

// PushgateCredentialsPath is the store file in cilock's state directory.
func PushgateCredentialsPath() (string, error) {
	dir, err := cilockStateDirectory()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "pushgate-credentials.json"), nil
}

func loadPushgateCredentials(path string) (*pushgateCredentialFileStore, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return &pushgateCredentialFileStore{Credentials: map[string]PushgateCredential{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read Pushgate credential store: %w", err)
	}
	// A symlink or anything but a regular file is not the store cilock wrote.
	// Windows has no owner-only mode; the state directory's ACL check is its
	// access control there (privateDirectoryMode, checkStateDirectoryACL).
	if !info.Mode().IsRegular() || (runtime.GOOS != goosWindows && info.Mode().Perm()&0o077 != 0) {
		return nil, ErrPushgateStoreUnsafe
	}
	var s pushgateCredentialFileStore
	if err := readStoreFile(path, "Pushgate credential store", &s); err != nil {
		return nil, err
	}
	if s.Credentials == nil {
		s.Credentials = map[string]PushgateCredential{}
	}
	return &s, nil
}

// SavePushgateCredential writes (or replaces) the record for its key.
func SavePushgateCredential(c PushgateCredential) error {
	key, err := PushgateCredentialKeyFromURL(c.Key)
	if err != nil {
		return err
	}
	if c.Password == "" {
		return errors.New("refusing to store an empty Pushgate credential")
	}
	if c.Username == "" {
		c.Username = "pushgate"
	}
	c.Key = key
	path, err := PushgateCredentialsPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create cilock state directory: %w", err)
	}
	// Read, edit and write under the store lock: two connects for different
	// repositories must not each write back a store missing the other's record.
	return withStoreLock(path, func() error {
		// An unsafe store is refused for writes too: merging into it would keep
		// records others may have read, and replacing it would silently drop every
		// other repository's credential. The person fixes the mode first.
		s, err := loadPushgateCredentials(path)
		if err != nil {
			return err
		}
		s.Credentials[key] = c
		data, err := json.MarshalIndent(s, "", "  ")
		if err != nil {
			return err
		}
		return writeStoreFile0600(path, data)
	})
}

// RemovePushgateCredential deletes the record for exactly key, under the same
// store lock SavePushgateCredential takes, so a concurrent connect for another
// repository keeps its record (#12816). removed is false when nothing is stored
// for key; a store file that does not exist counts, since nothing was ever
// stored. An unsafe or unreadable store is an error, never "nothing to
// remove": the caller cannot tell an absent record from one it failed to read.
func RemovePushgateCredential(key string) (removed bool, err error) {
	key, err = PushgateCredentialKeyFromURL(key)
	if err != nil {
		return false, err
	}
	path, err := PushgateCredentialsPath()
	if err != nil {
		return false, err
	}
	// No store file: nothing to remove, and no reason to create the state
	// directory and its lockfile to say so. Any other Lstat answer goes through
	// the lock and the load, which name it.
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	err = withStoreLock(path, func() error {
		s, err := loadPushgateCredentials(path)
		if err != nil {
			return err
		}
		if _, ok := s.Credentials[key]; !ok {
			return nil
		}
		delete(s.Credentials, key)
		data, err := json.MarshalIndent(s, "", "  ")
		if err != nil {
			return err
		}
		if err := writeStoreFile0600(path, data); err != nil {
			return err
		}
		removed = true
		return nil
	})
	return removed, err
}

// CheckPushgateCredentialStore reports whether a credential could be saved
// now: the state directory resolves, an existing store is safe to read, and
// the directory takes a new file (a save writes its lock and a temporary file
// there). `cilock pushgate connect` asks before it spends a single-use setup
// link, so a save that was always going to fail costs no redemption.
func CheckPushgateCredentialStore() error {
	path, err := PushgateCredentialsPath()
	if err != nil {
		return err
	}
	if _, err := loadPushgateCredentials(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create cilock state directory: %w", err)
	}
	probe, err := os.CreateTemp(dir, ".pushgate-credentials-probe-*")
	if err != nil {
		return fmt.Errorf("the cilock state directory %s does not accept new files: %w", dir, err)
	}
	name := probe.Name()
	_ = probe.Close()
	return os.Remove(name)
}

// LookupPushgateCredential returns the record for exactly key, or (nil, nil)
// when there is none. An unsafe or unreadable store is an error, never an
// absence: the caller then answers git with nothing.
func LookupPushgateCredential(key string) (*PushgateCredential, error) {
	path, err := PushgateCredentialsPath()
	if err != nil {
		return nil, err
	}
	s, err := loadPushgateCredentials(path)
	if err != nil {
		return nil, err
	}
	c, ok := s.Credentials[key]
	if !ok || c.Key != key {
		return nil, nil
	}
	return &c, nil
}
