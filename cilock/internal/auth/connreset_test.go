// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
)

// The reset the network stack really returns on this platform, wrapped the way
// net/http hands it back, is a dropped connection. On Windows that is
// WSAECONNRESET (10054), not syscall.ECONNRESET.
func TestDroppedConnectionMatchesThisPlatformsReset(t *testing.T) {
	native := syscall.ECONNRESET
	if runtime.GOOS == "windows" {
		native = syscall.Errno(10054)
	}
	wrapped := fmt.Errorf("agent exchange nonce at x: %w",
		&net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("wsarecv", native)})
	assert.True(t, droppedConnection(wrapped), "%v", wrapped)
	assert.False(t, droppedConnection(fmt.Errorf("refused: %w", syscall.ECONNREFUSED)))
}
