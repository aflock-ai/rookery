// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package commandrun

import (
	"os"
	"sync/atomic"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/log"
)

// EnvVarFsVerity controls opportunistic fs-verity sealing of product
// files. Values:
//   - "" / "0" / "off": disabled
//   - "auto": probe at startup; seal each product where supported
//   - "1" / "on": REQUIRE successful probe; error if FS doesn't support
const EnvVarFsVerity = "CILOCK_FSVERITY"

// fsVerityState records the trace-wide fs-verity probe, made once at trace
// start. No product is sealed today, so Sealed and SealFailures stay 0; they
// are kept because Diagnostics reports them.
type fsVerityState struct {
	Available    bool
	ProbeError   error
	Sealed       atomic.Uint64
	SealFailures atomic.Uint64
}

// probeFsVerity decides whether to enable fs-verity sealing for
// this trace. Returns nil + state when disabled; state with
// Available=true when the FS supports it; error when explicitly
// required but unsupported.
func probeFsVerity(workspaceDir string) (*fsVerityState, error) {
	mode := os.Getenv(EnvVarFsVerity)
	switch mode {
	case "", "0", "off":
		return nil, nil
	case "auto", "1", "on":
		// continue
	default:
		log.Debugf("(fsverity) unknown %s=%q; disabled", EnvVarFsVerity, mode)
		return nil, nil
	}
	required := mode == "1" || mode == "on"
	state := &fsVerityState{}
	if err := cryptoutil.VeritySupported(workspaceDir); err != nil {
		state.ProbeError = err
		if required {
			return nil, &fsVerityUnavailableError{cause: err}
		}
		log.Debugf("(fsverity) probe failed (auto-mode): %v", err)
		return state, nil
	}
	state.Available = true
	log.Debugf("(fsverity) probe OK on %s; sealing enabled", workspaceDir)
	return state, nil
}

type fsVerityUnavailableError struct {
	cause error
}

func (e *fsVerityUnavailableError) Error() string {
	return "fs-verity required but unsupported on workspace FS: " + e.cause.Error()
}

func (e *fsVerityUnavailableError) Unwrap() error { return e.cause }
