// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build go1.27

package compositesig

import (
	"crypto/mldsa"
	"errors"
	"fmt"
	"sync"
)

// mldsaAvailable reports whether crypto/mldsa works in this binary. Under
// the FIPS 140-3 module v1.0.0 every constructor returns an error, so one is
// probed; any byte string of the right length is a valid ML-DSA-44 key.
var mldsaAvailable = sync.OnceValue(func() bool {
	_, err := mldsa.NewPublicKey(mldsa.MLDSA44(), make([]byte, mldsa.MLDSA44PublicKeySize))
	return err == nil
})

func (a *Algorithm) mldsaParams() mldsa.Parameters {
	if a.mldsaName == "ML-DSA-87" {
		return mldsa.MLDSA87()
	}
	return mldsa.MLDSA65()
}

func mldsaCheckPublicKey(a *Algorithm, pub []byte) error {
	if !mldsaAvailable() {
		return ErrMLDSAUnavailable
	}
	if _, err := mldsa.NewPublicKey(a.mldsaParams(), pub); err != nil {
		return fmt.Errorf("compositesig: ML-DSA component: %w", err)
	}
	return nil
}

func mldsaVerify(a *Algorithm, pub, msg, sig []byte) error {
	if !mldsaAvailable() {
		return ErrMLDSAUnavailable
	}
	k, err := mldsa.NewPublicKey(a.mldsaParams(), pub)
	if err != nil {
		return errors.Join(ErrInvalidSignature, err)
	}
	if mldsa.Verify(k, msg, sig, &mldsa.Options{Context: a.label}) != nil {
		return ErrInvalidSignature
	}
	return nil
}
