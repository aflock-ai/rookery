//go:build !linux && !windows

package nodetpm

import (
	"errors"

	"github.com/google/go-tpm/tpm2/transport"
)

// errNoDevice is a variable rather than a literal in the return, so a caller's
// `if err != nil` is not provably always true to staticcheck (SA4023) on the
// platforms that build this stub; cli/node.go failed darwin lint that way.
var errNoDevice = errors.New("nodetpm: TPM device access is supported on Linux only")

// OpenDevice is Linux only in v5.0.
func OpenDevice(string) (transport.TPMCloser, error) {
	return nil, errNoDevice
}
