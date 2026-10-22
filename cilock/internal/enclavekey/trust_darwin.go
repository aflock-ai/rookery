// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build darwin

package enclavekey

import (
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// codesignPath is the system codesign, on the SIP-protected volume. cilock
// links no Security.framework, so it asks codesign.
const codesignPath = "/usr/bin/codesign"

// csRuntime is the CodeDirectory flag for the hardened runtime, which keeps
// DYLD_INSERT_LIBRARIES and debuggers out of the helper.
const csRuntime = 0x10000

// requirement is the Developer ID designated requirement for the helper:
// Apple's chain, the Developer ID intermediate, a Developer ID Application
// leaf of teamID, and the helper's identifier.
func requirement(teamID string) string {
	return `anchor apple generic and identifier "` + HelperIdentifier + `"` +
		` and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13]` +
		` and certificate leaf[subject.OU] = "` + teamID + `"`
}

// VerifyHelper decides whether the running process pid is the genuine
// cilock-enclave helper: signed by TeamID's Developer ID with the helper's
// identifier, under the hardened runtime. The caller starts the helper and
// holds its stdin open, so the pid names that child throughout, and sends it
// nothing until this returns nil.
//
// It checks the RUNNING process, not the file it was started from: a numeric
// argument makes codesign validate the process's dynamic code-signing state,
// and -v adds a full static check of its code. A file swapped after exec
// cannot pass, because the kernel's record is of what was mapped.
func VerifyHelper(pid int) error {
	if TeamID == "" {
		return ErrNoTeamID
	}
	if err := checkRequirement(pid, requirement(TeamID)); err != nil {
		return err
	}
	return checkHardenedRuntime(pid)
}

func checkRequirement(pid int, req string) error {
	out, err := exec.Command(codesignPath, "--verify", "--strict", "-v", "--test-requirement", "="+req, strconv.Itoa(pid)).CombinedOutput() // #nosec G204 -- fixed binary; req is built from constants
	if err != nil {
		return fmt.Errorf("its code signature does not satisfy %s: %v: %s", req, err, strings.TrimSpace(string(out)))
	}
	return nil
}

var codeDirectoryFlags = regexp.MustCompile(`(?m)^CodeDirectory .*\bflags=0x([0-9a-fA-F]+)`)

func checkHardenedRuntime(pid int) error {
	out, err := exec.Command(codesignPath, "--display", "-v", strconv.Itoa(pid)).CombinedOutput() // #nosec G204 -- fixed binary and a pid
	if err != nil {
		return fmt.Errorf("read its code signature: %v: %s", err, strings.TrimSpace(string(out)))
	}
	m := codeDirectoryFlags.FindSubmatch(out)
	if m == nil {
		return errors.New("its code signature names no CodeDirectory flags")
	}
	flags, err := strconv.ParseUint(string(m[1]), 16, 32)
	if err != nil {
		return fmt.Errorf("its CodeDirectory flags %q: %w", m[1], err)
	}
	if flags&csRuntime == 0 {
		return fmt.Errorf("it is not signed with the hardened runtime (CodeDirectory flags 0x%x)", flags)
	}
	return nil
}
