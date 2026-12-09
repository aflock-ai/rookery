// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// unguardedTransports are the http.Transport literals in cilock's bearer
// paths that are not built from http.DefaultTransport and do not take
// credguard.Guard, each with why no credential rides on it.
var unguardedTransports = map[string]string{
	"cilock/internal/cilockd/status.go":       "dials the local cilockd unix socket; sends no credential",
	"cilock/cli/doctor_daemon.go":             "dials the local cilockd unix socket; sends no credential",
	"cilock/internal/cilockd/status_owner.go": "dials the owner-only cilockd unix socket after Verify; sends no credential",
	"cilock/internal/cilockd/stdiorelay.go":   "dials only the owner-only cilockd door (a unix socket re-verified for owner, 0700 dir, 0600 socket and no symlink, or the Windows pipe whose server is checked to be the cilockd service) before every dial, so the agent's MCP token never leaves the host or reaches a process another user can bind",
	"cilock/internal/cilockd/ownerchannel.go": "probes the owner-only cilockd pipe through its verified dial with a GET that carries no credential",
}

// TestEveryTransportIsGuarded holds #24994's structure: the cleartext refusal
// lives in the transport, so a transport built from scratch (not a clone of
// http.DefaultTransport, which carries the guard) is a bearer path with no
// guard unless it takes credguard.Guard on the same line.
func TestEveryTransportIsGuarded(t *testing.T) {
	root := filepath.Join("..", "..")
	dirs := []string{
		"cilock",
		"attestation/archivista",
		"attestation/githuboidc",
		"attestation/policy",
		"plugins/signers/fulcio",
		"plugins/attestors/github",
		"plugins/attestors/github-review",
		"plugins/attestors/k8smanifest",
	}
	seen := map[string]bool{}
	for _, dir := range dirs {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "cilock/internal/cleartexttest/") {
				return nil // test infrastructure; its transport is guarded
			}
			b, err := os.ReadFile(path) //nolint:gosec // a repository source file
			if err != nil {
				return err
			}
			for i, line := range strings.Split(string(b), "\n") {
				if !strings.Contains(line, "http.Transport{") || strings.Contains(line, "credguard.Guard(") {
					continue
				}
				if _, ok := unguardedTransports[rel]; ok {
					seen[rel] = true
					continue
				}
				t.Errorf("%s:%d builds an http.Transport without credguard.Guard; a bearer on it could go out in clear (#24994). Clone http.DefaultTransport, wrap it in credguard.Guard, or list it in unguardedTransports with why it carries no credential", rel, i+1)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for rel := range unguardedTransports {
		if !seen[rel] {
			t.Errorf("unguardedTransports lists %s, which no longer builds a transport: remove it", rel)
		}
	}
}
