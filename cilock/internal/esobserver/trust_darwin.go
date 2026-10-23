// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build darwin

package esobserver

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// codesignPath is the system codesign, on the SIP-protected volume.
const codesignPath = "/usr/bin/codesign"

// csRuntime is the CodeDirectory flag for the hardened runtime.
const csRuntime = 0x10000

const (
	// Identifier is the observer's code-signing identifier: the App ID that
	// holds the Endpoint Security entitlement.
	Identifier = "com.testifysec.cilock"
	// TeamID is the Apple Developer team that signs the observer.
	TeamID = "BV6FQB74F8"
)

// requirement admits an observer signed by teamID with the ES entitlement,
// whatever its leaf class.
//
// get-task-allow must be absent: with it, a same-uid process can take the
// observer's task port and patch it, which design section 10 relies on the
// hardened runtime to refuse. A Development signature does not add it on its
// own, but a build that did would otherwise pass (Codex on #14733).
func requirement(teamID string) string {
	return `anchor apple generic and identifier "` + Identifier + `"` +
		` and certificate leaf[subject.OU] = "` + teamID + `"` +
		` and entitlement["com.apple.developer.endpoint-security.client"] exists` +
		` and !(entitlement["com.apple.security.get-task-allow"] exists)`
}

// signingClass is one leaf class the observer may be signed with: the
// launch-privilege observer.signing value and the clause that admits it.
type signingClass struct {
	signing, clause string
}

// signingClasses are tried in order, Developer ID first: the Developer ID
// CA intermediate and the Developer ID Application leaf marker, then the
// WWDR intermediate an Apple Development leaf chains to. The two
// intermediates are different certificates, so no signature satisfies both.
// The class comes from the requirement the running process satisfied, never
// from the observer's report (macos-alps2-es-appattest.md section 5).
var signingClasses = []signingClass{
	{nodeevidence.ObserverSigningDeveloperID, ` and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists`},
	{nodeevidence.ObserverSigningDevelopment, ` and certificate 1[field.1.2.840.113635.100.6.2.1]`},
}

// VerifyObserver decides whether the running process pid is the genuine
// observer: one of the requirements above, checked on the process
// (codesign's dynamic validation of a numeric argument, plus a static check
// at -v), and the hardened runtime. The caller holds the observer blocked in
// its handshake, so pid names it throughout. It returns the signing class of
// the requirement the process satisfied and its cdhash, read in the same
// codesign call that checked the runtime flag.
func VerifyObserver(pid int) (Identity, error) {
	return verify(strconv.Itoa(pid))
}

// VerifyObserverFile is the same check on the file at path, made before
// cilock executes it: only a file that already passes is handed the report
// socket. The path must be absolute, since codesign reads an argument that
// begins with a digit as a pid.
func VerifyObserverFile(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("observer path %q is not absolute", path)
	}
	_, err := verify(path)
	return err
}

func verify(target string) (Identity, error) {
	signing, err := classify(target, TeamID, checkRequirement)
	if err != nil {
		return Identity{}, err
	}
	cdhash, err := checkHardenedRuntime(target)
	if err != nil {
		return Identity{}, err
	}
	return Identity{CDHash: cdhash, Signing: signing}, nil
}

// classify returns the signing class of the first requirement target
// satisfies, or every refusal when it satisfies none.
func classify(target, teamID string, check func(target, req string) error) (string, error) {
	var errs []error
	for _, c := range signingClasses {
		err := check(target, requirement(teamID)+c.clause)
		if err == nil {
			return c.signing, nil
		}
		errs = append(errs, fmt.Errorf("as %s: %w", c.signing, err))
	}
	return "", errors.Join(errs...)
}

// checkRequirement and checkHardenedRuntime take a pid (as a decimal string)
// or an absolute path.
func checkRequirement(target, req string) error {
	out, err := exec.Command(codesignPath, "--verify", "--strict", "-v", "--test-requirement", "="+req, target).CombinedOutput() // #nosec G204 -- fixed binary; req is built from constants, target is a pid or an absolute path
	if err != nil {
		return fmt.Errorf("its code signature does not satisfy %s: %v: %s", req, err, strings.TrimSpace(string(out)))
	}
	return nil
}

var (
	codeDirectoryFlags = regexp.MustCompile(`(?m)^CodeDirectory .*\bflags=0x([0-9a-fA-F]+)`)
	cdhashLine         = regexp.MustCompile(`(?m)^CDHash=([0-9a-f]{40})$`)
)

// checkHardenedRuntime requires the hardened-runtime flag and returns the
// cdhash from the same output, so both describe one read of the signature.
// -vvv is the verbosity at which codesign prints CDHash.
func checkHardenedRuntime(target string) (string, error) {
	out, err := exec.Command(codesignPath, "--display", "-vvv", target).CombinedOutput() // #nosec G204 -- fixed binary and a pid or an absolute path
	if err != nil {
		return "", fmt.Errorf("read its code signature: %v: %s", err, strings.TrimSpace(string(out)))
	}
	m := codeDirectoryFlags.FindSubmatch(out)
	if m == nil {
		return "", errors.New("its code signature names no CodeDirectory flags")
	}
	flags, err := strconv.ParseUint(string(m[1]), 16, 32)
	if err != nil {
		return "", fmt.Errorf("its CodeDirectory flags %q: %w", m[1], err)
	}
	if flags&csRuntime == 0 {
		return "", fmt.Errorf("it is not signed with the hardened runtime (CodeDirectory flags 0x%x)", flags)
	}
	h := cdhashLine.FindAllSubmatch(out, -1)
	if len(h) != 1 {
		return "", fmt.Errorf("its code signature names %d cdhashes, want one", len(h))
	}
	return string(h[0][1]), nil
}
