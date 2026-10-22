// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build !darwin

package enclavekey

// VerifyHelper refuses everywhere but macOS: there is no Secure
// Enclave, and no Apple code signature to check.
func VerifyHelper(int) error { return ErrUnsupported }
