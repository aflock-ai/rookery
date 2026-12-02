// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build windows

package auth

import (
	"errors"
	"syscall"
)

// wsaeconnreset is WSAECONNRESET, the Winsock code a reset connection carries
// on Windows. syscall.ECONNRESET there is an invented errno the network stack
// never returns, so matching it alone misses every real reset.
const wsaeconnreset = syscall.Errno(10054)

// connectionReset reports a connection the peer reset.
func connectionReset(err error) bool {
	return errors.Is(err, wsaeconnreset) || errors.Is(err, syscall.ECONNRESET)
}
