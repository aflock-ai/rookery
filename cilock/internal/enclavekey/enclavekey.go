// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package enclavekey holds the key of a device-bound agent principal (tier B)
// in this Mac's Secure Enclave, the macOS counterpart of internal/agentdevicekey's
// TPM key (docs/design/planned/macos-secure-enclave-helper.md in the judge
// repository, #12013).
//
// cilock links no Apple framework. It reaches the Enclave through the
// cilock-enclave helper, a separately signed binary installed beside cilock,
// over a versioned JSON-lines protocol on the helper's stdio, and it trusts
// that helper only after checking the running process's code signature
// (trust_darwin.go). Without the helper, nothing here works and everything
// else in cilock does.
package enclavekey

import (
	"errors"
	"runtime"
)

const (
	// Custody is what the platform records for a key held this way. Without
	// MDM attestation it stays claimed (docs/architecture/alps2-contract.md A4).
	Custody = "secure_enclave"
	// HelperName is the helper's executable name, inside HelperName.app
	// beside cilock: a provisioning profile embeds only in a bundle.
	HelperName = "cilock-enclave"
	// HelperIdentifier is the code-signing identifier the helper must carry.
	HelperIdentifier = "com.testifysec.cilock-enclave"
	// TeamID is the Apple Developer Team ID that must sign the helper:
	// TestifySec Inc, confirmed for #12013 on 2026-10-23. An empty value
	// refuses every helper.
	TeamID = "BV6FQB74F8"
)

// Supported is whether this build can hold a key in a Secure Enclave at all.
const Supported = runtime.GOOS == "darwin"

// ErrUnsupported refuses the Enclave on any OS but macOS.
var ErrUnsupported = errors.New("enclavekey: the Secure Enclave exists on macOS only")

// ErrNoTeamID refuses a cilock built before the helper's signing team was
// named: it has no way to tell the genuine helper from any other binary.
var ErrNoTeamID = errors.New("enclavekey: this cilock was built without the helper's Apple Team ID, so it cannot verify the " + HelperName + " helper")
