// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build !darwin

package esobserver

import "errors"

// ErrUnsupported refuses the observer on any OS but macOS.
var ErrUnsupported = errors.New("esobserver: the Endpoint Security observer exists on macOS only")

// VerifyObserver refuses everywhere but macOS: there is no Endpoint
// Security and no Apple code signature to check.
func VerifyObserver(int) (Identity, error) { return Identity{}, ErrUnsupported }

// VerifyObserverFile refuses everywhere but macOS, as VerifyObserver does.
func VerifyObserverFile(string) error { return ErrUnsupported }
