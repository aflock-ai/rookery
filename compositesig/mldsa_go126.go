// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build !go1.27

package compositesig

// Before Go 1.27 there is no crypto/mldsa: every composite operation fails
// closed with ErrMLDSAUnavailable (mldsa_go127.go is the real one).

func mldsaAvailable() bool { return false }

func mldsaFromSeed(*Algorithm, []byte) (mldsaSigner, []byte, error) {
	return nil, nil, ErrMLDSAUnavailable
}

func mldsaCheckPublicKey(*Algorithm, []byte) error { return ErrMLDSAUnavailable }

func mldsaVerify(*Algorithm, []byte, []byte, []byte) error { return ErrMLDSAUnavailable }
