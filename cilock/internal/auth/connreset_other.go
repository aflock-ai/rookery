// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build !windows

package auth

import (
	"errors"
	"syscall"
)

// connectionReset reports a connection the peer reset.
func connectionReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET)
}
