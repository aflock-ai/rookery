// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package enclavekey

import (
	"crypto/sha256"
	"errors"
	"fmt"
)

// App Attest through the helper (judge docs/design/planned/macos-app-attest.md
// §6, #14682). The helper unwraps the Enclave key from key_data and hashes its
// public half with the challenge itself; cilock only names the key and the
// request. The platform verifies what comes back.

// ErrNoAppAttest is a helper that cannot use App Attest: one whose probe did
// not advertise it (an older helper, or one without the entitlement) or that
// answered no_app_attest (before macOS 27, App Attest answers unsupported on
// every Mac). The key still works; it enrolls as claimed custody.
var ErrNoAppAttest = errors.New("enclavekey: this helper cannot use App Attest (it needs macOS 27 or later and the App Attest entitlement)")

// maxAttestation is the platform's bound on an attestation object
// (judge-api pkg/appattest MaxAttestationBytes).
const maxAttestation = 16 << 10

// AppAttest asks the helper to attest the Enclave key keyData names, bound to
// challenge. It answers the App Attest key's id and the attestation object,
// or ErrNoAppAttest, or another error that must refuse the enrollment.
func (h *Helper) AppAttest(keyData, challenge []byte) (keyID, attestation []byte, err error) {
	if len(challenge) != sha256.Size {
		return nil, nil, fmt.Errorf("enclavekey: an App Attest challenge is %d bytes, not %d", sha256.Size, len(challenge))
	}
	h.mu.Lock()
	advertised := h.appAttest
	h.mu.Unlock()
	if !advertised {
		return nil, nil, ErrNoAppAttest
	}
	var r struct {
		KeyID       []byte `json:"key_id"`
		Attestation []byte `json:"attestation"`
	}
	err = h.call(map[string]any{"op": "app-attest-attest", fieldKeyData: keyData, "challenge": challenge}, &r)
	var refused *helperError
	if errors.As(err, &refused) && refused.Code == "no_app_attest" {
		return nil, nil, ErrNoAppAttest
	}
	if err != nil {
		return nil, nil, err
	}
	if len(r.KeyID) != sha256.Size {
		return nil, nil, fmt.Errorf("enclavekey: the helper's App Attest key id is %d bytes, not %d", len(r.KeyID), sha256.Size)
	}
	if len(r.Attestation) == 0 || len(r.Attestation) > maxAttestation {
		return nil, nil, fmt.Errorf("enclavekey: the helper's attestation is %d bytes, not 1 to %d", len(r.Attestation), maxAttestation)
	}
	return r.KeyID, r.Attestation, nil
}
